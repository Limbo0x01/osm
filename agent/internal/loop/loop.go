// Package loop is the agent cycle (port of scripts/qwen_agent.py's CTF loop): model -> tool calls (supervised,
// scope-checked, jailed) -> blackboard + audit -> evidence gate on the final answer. Run does one-shot tasks with
// fresh attempts; Turn is one step loop over a conversation, which the chat calls per message.
package loop

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"osm/internal/hooks"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"

	"osm/internal/audit"
	"osm/internal/blackboard"
	"osm/internal/evidence"
	"osm/internal/model"
	"osm/internal/supervisor"
	"osm/internal/term"
	"osm/internal/tools"
)

type Config struct {
	Named       bool                              // the task names the flag format, so the model's wrapper is kept
	MaxSteps    int                               // model turns with tool calls per attempt (push-backs and refused repeats don't count)
	Attempts    int                               // fresh attempts when one ends without an accepted flag
	Ctx         int                               // the model server's context window, in tokens
	Effort      string                            // off|low|medium|high|xhigh; "" = high
	Reply       int                               // tokens allowed per reply; 0 = 2048, what the 1.7B was trained with
	Log         func(Event)                       // progress for people; nil = quiet
	Live        func(c tools.Call) io.WriteCloser // a jailed command's output while it runs (closed when it ends); nil = none
	Delegate    bool                              // offer the delegate tool: a helper with its own context runs a sub-task (the chat)
	Agents      []tools.Agent                     // the kinds of helper delegate offers
	Models      map[string]HelperModel            // by the name a kind gives
	AtOnce      int                               // helpers working at the same time; 0 = 4
	Inbox       func() []string                   // what the user typed since the last step, for the model to see now; nil = none
	Helper      bool                              // a helper: told when its limits are near, so that it reports in time
	Start       string                            // a hunt's start page: osm makes the first requests itself; "" = the model does
	NoFlagCheck bool                              // not a flag job (a chat message about something else): no push-back, only found flags reported
}

// Event is one piece of progress. Kind: step (a model reply: Step, Prompt, Gen tokens, TPS), tool (Tool, Args as the model
// sent them, Out as the model saw it), answer (Text), user (Text: what the user added), verdict (Verdict), note (Text, prefixed "[agent] ", ...).
// Args, Out and Text are untrusted: clean them (term.Clean) before printing.
type Event struct {
	Kind              string
	Step, Prompt, Gen int
	TPS               float64
	Tool, Args, Out   string
	Result            tools.Result // tool: how the call went (Ran, Exit, Took)
	Text              string
	Verdict           evidence.Verdict
	Sub               int // the helper it comes from, 0 = the main agent
}

// Text renders events as the one-shot CLI's progress lines on w, cleaned.
func Text(w io.Writer) func(Event) {
	return func(ev Event) {
		var s string
		switch ev.Kind {
		case "step":
			s = fmt.Sprintf("[step %d] %d+%d tokens", ev.Step, ev.Prompt, ev.Gen)
		case "tool":
			s = fmt.Sprintf("[%s] %s\n  -> %.300s", ev.Tool, ev.Args, ev.Out)
		case "answer":
			s = "[answer] " + ev.Text
		case "verdict":
			if v := ev.Verdict; v.OK {
				s = fmt.Sprintf("[gate] accepted %s (proof %s)", v.Claim, v.ExecID)
			} else {
				s = fmt.Sprintf("[gate] rejected %s: %s", v.Claim, v.Reason)
			}
		default:
			s = ev.Text
		}
		fmt.Fprintln(w, term.Clean(s))
	}
}

type Engine struct {
	Answer string // the last attempt's final reply
	Model  *model.Client
	Tools  *tools.Tools
	State  *blackboard.State
	Audit  *audit.Log
	Sup    *supervisor.Supervisor
	Hooks  hooks.Hooks // the user's scripts around each call
	Cfg    Config

	crewMu sync.Mutex // a helper's fields until it ends
	crew   []*helper  // the conversation's helpers, id = index+1; only the turn's goroutine adds
	slots  chan struct{}
	logMu  sync.Mutex // helpers report progress too: one event at a time
}

// overflowRE: a server saying the prompt didn't fit (llama-server "context size", OpenAI "context length" /
// context_length_exceeded, Anthropic "prompt is too long"), not a timeout's "context deadline exceeded".
var overflowRE = regexp.MustCompile(`(?i)context[ _](size|length|window|limit)|too long|too many tokens`)

const (
	replyRoom    = 2048  // tokens kept free for the reply (= max new tokens)
	summaryChars = 4000  // state summary size when it replaces old history
	clearAt      = 32000 // tokens: past this (or half the window) old tool output is cleared
	keepOutputs  = 4     // newest tool outputs always kept whole
	huntSteps    = 10    // left when a hunt hears what is open, if it hasn't wanted to end before
	huntCalls    = 5     // requests with test accounts that make a turn a hunt
	clearHead    = 200   // chars a cleared output keeps from its start
	answerChars  = 1500  // of a failed attempt's last reply, for the next one
)

func (e *Engine) emit(ev Event) {
	if e.Cfg.Log != nil {
		e.logMu.Lock()
		defer e.logMu.Unlock()
		e.Cfg.Log(ev)
	}
}

func (e *Engine) note(format string, a ...any) {
	e.emit(Event{Kind: "note", Text: fmt.Sprintf(format, a...)})
}

func (e *Engine) reply() int { return cmp.Or(e.Cfg.Reply, replyRoom) }

func (e *Engine) params() model.Params {
	p := model.Params{Temperature: 0.7, TopP: 0.8, TopK: 20, MaxTokens: e.reply(), Effort: e.Cfg.Effort}
	if eff, _ := model.NormalizeEffort(p.Effort); eff != "" && eff != "off" {
		p.Temperature, p.TopP = 0.6, 0.95
	}
	return p
}

// Run works the task until a flag passes the gate, the attempts run out, a cap or the kill switch stops it, or
// ctx is cancelled. Status: solved | unsolved | killed | error. The state is saved after every step.
func (e *Engine) Run(ctx context.Context) (string, error) {
	st := e.State
	e.Audit.Write("start", map[string]any{"task": st.Task, "scope": st.Scope, "assets": st.Assets, "attempt": st.Attempt})
	for {
		answer, stop, err := e.attempt(ctx)
		if err != nil {
			e.finish("error", err.Error())
			return "error", err
		}
		e.Answer = answer
		proven := slices.ContainsFunc(st.Findings, func(v evidence.Verdict) bool { return v.OK })
		if stop == "killed" {
			return e.finish("killed", "kill switch or interrupt")
		}
		if e.Gate(answer, st.Task) || proven {
			return e.finish("solved", "")
		}
		if stop != "" || st.Attempt >= e.Cfg.Attempts {
			return e.finish("unsolved", stop)
		}
		st.Attempt++
		e.Sup.NewAttempt()
		e.note("[agent] no accepted flag: fresh attempt %d/%d", st.Attempt, e.Cfg.Attempts)
	}
}

func (e *Engine) finish(status, reason string) (string, error) {
	e.State.Status = status
	e.Audit.Write("end", map[string]any{"status": status, "reason": reason})
	e.note("[agent] %s %s", status, reason)
	return status, e.State.Save()
}

// flagName: HTB{...}, picoCTF{...}, flag{...}: what counts as a flag where nobody spoke of one.
var flagName = regexp.MustCompile(`^([A-Z0-9_]+|(?i:\w*(flag|ctf)\w*))\{`)

// Gate checks every flag in answer against the logged tool outputs (exclude: text the user gave, whose example
// flags are not finds), records every verdict, accepted or not (with NoFlagCheck only accepted ones), and reports
// whether one passed.
func (e *Engine) Gate(answer, exclude string) bool {
	ok := false
	for _, v := range evidence.VerifyFlags(answer, exclude, e.State.Obs(), e.Cfg.Named) {
		if e.Cfg.NoFlagCheck && !flagName.MatchString(v.Claim) { // code the answer quotes: runtime{version}
			continue
		}
		if v.OK || !e.Cfg.NoFlagCheck {
			e.record(v)
		}
		ok = ok || v.OK
	}
	return ok
}

func (e *Engine) record(v evidence.Verdict) {
	e.State.Find(v)
	e.Audit.Write("verdict", map[string]any{"claim": v.Claim, "given": v.Given, "ok": v.OK, "exec_id": v.ExecID, "reason": v.Reason})
	e.emit(Event{Kind: "verdict", Verdict: v})
}

// attempt runs one episode. answer: the final reply ("" if none). stop: "killed", a cap reason, or "".
func (e *Engine) attempt(ctx context.Context) (answer, stop string, err error) {
	task := e.State.Task
	if len(e.State.Log()) > 0 { // resumed, or the attempt before failed: the chat is gone, the blackboard is the memory
		task += "\n\n" + e.past()
	}
	if e.State.Attempt > 1 {
		task += "\n\n[osm] The attempt before this one found no flag. Don't repeat what failed: use what it learned and try another way."
		if a := []rune(e.Answer); len(a) > 0 {
			task += " It ended with:\n" + string(a[:min(len(a), answerChars)])
		}
	}
	msgs := []model.Msg{{Role: "user", Content: task}}
	if e.Cfg.Start != "" && len(e.State.Log()) == 0 {
		msgs = append(msgs, e.groundwork(ctx)...)
	}
	_, answer, stop, err = e.Turn(ctx, msgs)
	return answer, stop, err
}

// keep writes a call's output to a file that later calls can read, and returns its name; "" when it can't. Never one
// that didn't run on the target, such as a page of the knowledge base: read from a file, its flags would pass for evidence.
func (e *Engine) keep(x blackboard.Exec) string {
	if e.Tools.Box.Spill == "" || !x.Ran {
		return ""
	}
	f := filepath.Join(e.Tools.Box.Spill, x.ID+".txt")
	if _, err := os.Stat(f); err != nil && os.WriteFile(f, []byte(x.Out), 0o600) != nil {
		return ""
	}
	return f
}

// kept is the file with the call output that a message shows; "" when there is none.
func (e *Engine) kept(shown string) string {
	for _, x := range e.State.Log() {
		if x.Ran && x.Out != "" && strings.HasPrefix(shown, x.Out) { // hints may follow it
			return e.keep(x)
		}
	}
	return ""
}

// past is what a new context is told of the calls so far: a line each, and where their whole outputs are.
func (e *Engine) past() string {
	s, dir := e.State.Summary(summaryChars), ""
	for _, x := range e.State.Log() {
		if f := e.keep(x); f != "" {
			dir = filepath.Dir(f)
		}
	}
	if dir != "" {
		s += "\n[The whole output of a call that ran: " + dir + "/ID.txt]"
	}
	return s
}

// Turn runs model steps on msgs until the model answers without tool calls, the step limit, a cap, the kill switch
// or ctx stops it. out is msgs with this turn appended (every tool call answered, so the conversation can go on);
// answer is the final reply ("" if none); stop is "killed", a cap reason, or "".
func (e *Engine) Turn(ctx context.Context, msgs []model.Msg) (out []model.Msg, answer, stop string, err error) {
	ctx, stopWatch := e.Audit.Watch(ctx) // the kill switch also ends a call or a reply that is under way
	defer stopWatch()
	st := e.State
	p := e.params()
	checks, lastTotal, since := 0, 0, 0
	review := e.Tools.Extra != nil && e.Tools.Extra.Review
	look := review || e.Tools.Extra != nil && e.Tools.Extra.Look // its report is all that comes out of it
	keep := min(e.Cfg.Ctx/2, clearAt)
	if review { // a bug is often two files that don't fit together: both must still be there
		keep = e.Cfg.Ctx / 2
	}
	final := false
	first, woken := len(e.crew), 0 // this job's helpers; steps their reports added
	defer func() { e.stopHelpers(first) }()
	from, told := len(st.Log()), false                                                                    // where this turn's calls start; told once: its limits (a helper), what is open (a hunt)
	report := func() bool { return look || !e.Cfg.Helper && investigated(st.Log()[from:]) >= reconCalls } // its report is what the user gets
	last := func() {
		final, told = true, true // small models use every step they have: one more, with nothing to call
		e.Sup.Close()            // a call cap reached at the same time must not take it away
		msgs = append(msgs, model.Msg{Role: "user", Content: "[osm] The steps are used up and there are no more tools. Write your report now, from what you have seen: each lead with its place (address, or file and line) and what shows it, or that there is none." + e.reconEnd()})
	}
	for step := 0; ; step++ {
		if step >= e.Cfg.MaxSteps+checks+e.Sup.Blocked+woken || step >= e.Cfg.MaxSteps+6+woken {
			if !report() || final {
				e.note("[agent] step limit (%d) reached", e.Cfg.MaxSteps)
				return msgs, "", "", nil
			}
			last()
		}
		if e.Audit.Killed() || ctx.Err() != nil {
			return msgs, "", "killed", nil
		}
		if r := e.Sup.Stop(); r != "" {
			if final || !report() {
				return msgs, "", r, nil
			}
			last()
		}
		if e.Cfg.Inbox != nil && step > 0 {
			for _, text := range e.Cfg.Inbox() {
				st.AddTask(text) // a compaction must not lose it
				e.Audit.Write("user", map[string]any{"text": text})
				e.emit(Event{Kind: "user", Text: text})
				msgs = append(msgs, model.Msg{Role: "user", Content: text})
			}
		}
		if left := e.Cfg.MaxSteps - step; (e.Cfg.Helper || look) && !told && step > 0 && (left <= nearSteps || e.Sup.CallsLeft() <= nearCalls) {
			told = true
			msgs = append(msgs, model.Msg{Role: "user", Content: fmt.Sprintf("[osm] You are near your limits: about %d replies and %d tool calls left. Start nothing new. Check or prove what you already suspect, then write your report.", left, e.Sup.CallsLeft())})
		}
		if left := e.Cfg.MaxSteps - step; !e.Cfg.Helper && !look && !told && (left <= huntSteps || e.Sup.CallsLeft() <= reconNear && investigated(st.Log()[from:]) >= reconCalls) && len(e.Tools.Stopped()) == 0 && e.hunted(st.Log()[from:]) {
			told = true
			if r := e.openWork(ctx, st.Log()[from:]); r != "" { // while there are steps left to act on it
				msgs = append(msgs, model.Msg{Role: "user", Content: fmt.Sprintf("About %d replies and %d tool calls are left. ", left, e.Sup.CallsLeft()) + r})
			}
		}
		if r := e.reports(first); r != "" {
			msgs = append(msgs, model.Msg{Role: "user", Content: r})
			woken++
		}
		if est := lastTotal + chars(msgs[since:])/2; est > keep {
			need := est // a batch worth the prompt cache it breaks; when the window is nearly full, anything
			if est > e.Cfg.Ctx-e.reply() {
				need = 1 // that beats the full compaction below, which breaks the cache too and keeps far less
			}
			if c, n := clearOld(msgs, need, e.kept); n > 0 {
				lastTotal = max(lastTotal-(chars(msgs[:since])-chars(c[:since]))/4, 0) // ~4 chars/token: the fewest freed
				msgs = c
				e.note("[agent] context ~%dk tokens: %d old tool outputs cut to their start, now ~%dk", est/1000, n,
					(lastTotal+chars(msgs[since:])/2)/1000)
			}
		}
		if lastTotal+chars(msgs[since:])/2 > e.Cfg.Ctx-e.reply() { // ~2 chars/token: conservative for junk output
			msgs, lastTotal, since = e.compact(msgs, true), 0, 0
			e.note("[agent] context nearly full: old turns replaced by the state summary")
		}
		schema := e.Schema()
		if final {
			schema = nil
		}
		rep, err := e.Model.Chat(ctx, msgs, schema, p)
		if err != nil && ctx.Err() == nil && overflowRE.MatchString(err.Error()) {
			msgs = e.compact(msgs, false) // overflow despite the estimate: task + summary only, once
			rep, err = e.Model.Chat(ctx, msgs, schema, p)
		}
		if err != nil {
			if ctx.Err() != nil {
				return msgs, "", "killed", nil
			}
			return msgs, "", "", err
		}
		e.Sup.Spend(rep.GenTokens)
		m := rep.Msg
		m.Content, m.Reasoning = cut(m.Content), cut(m.Reasoning)
		var calls []tools.Call
		for i, c := range m.ToolCalls {
			call := tools.Call{Name: c.Function.Name, Args: c.Function.Arguments}
			if call.Args != "" && !json.Valid([]byte(call.Args)) { // the reply limit cut it. Sent back as it is, the server refuses the whole conversation
				call.Args, call.Err = "{}", "(not run: this call was cut off or is no valid JSON. Send it again, with fewer calls in one reply)"
				m.ToolCalls[i].Function.Arguments = call.Args
			}
			calls = append(calls, call)
		}
		if len(calls) == 0 { // the server left a <tool_call> unparsed: parse it ourselves
			calls = tools.TextCalls(m.Content)
			for i, c := range calls { // and keep it as a real call, as if the server had parsed it
				tc := model.ToolCall{ID: fmt.Sprintf("call_%d_%d", st.Steps+1, i), Type: "function"}
				tc.Function.Name, tc.Function.Arguments = c.Name, c.Args
				m.ToolCalls = append(m.ToolCalls, tc)
			}
			if len(calls) > 0 {
				m.Content = tools.StripCalls(m.Content)
			}
		}
		if final {
			calls, m.ToolCalls = nil, nil
		}
		msgs = append(msgs, model.Msg{Role: "assistant", Content: m.Content, Reasoning: m.Reasoning, ToolCalls: m.ToolCalls})
		lastTotal, since = rep.PromptTokens+rep.GenTokens, len(msgs)
		st.Step()
		e.emit(Event{Kind: "step", Step: st.Steps, Prompt: rep.PromptTokens, Gen: rep.GenTokens, TPS: rep.TPS})
		if rep.Cut {
			e.note("[agent] reply cut at the %d-token reply limit", e.reply())
		}
		if len(calls) == 0 && rep.Cut && strings.TrimSpace(m.Content) == "" && checks < 2 { // cut while thinking or writing a call: no answer
			checks++
			msgs = append(msgs, model.Msg{Role: "user", Content: "Your last reply was cut at the length limit before it said anything. Go on, in shorter steps."})
			continue
		}
		if len(calls) == 0 && strings.TrimSpace(m.Content) == "" && !final && !look && report() {
			last()
			continue
		}
		if len(calls) == 0 {
			var bad []evidence.Verdict
			for _, v := range evidence.VerifyFlags(m.Content, "", st.Obs(), e.Cfg.Named) {
				if !v.OK && !e.Cfg.NoFlagCheck && !strings.Contains(st.Task, v.Claim) { // the task's own text is no guess
					bad = append(bad, v)
				}
			}
			if len(bad) > 0 && len(st.Obs()) > 0 && checks < 2 { // a 1.7B can "remember" a flag it never saw
				checks++
				var claims []string
				for _, v := range bad {
					e.record(v)
					claims = append(claims, v.Claim)
				}
				msg := fmt.Sprintf("Check: %s %s. Don't guess a flag: keep investigating with the tools, or say "+
					"you haven't found it yet.", strings.Join(claims, ", "), bad[0].Reason)
				e.note("[verifier] %s", msg)
				msgs = append(msgs, model.Msg{Role: "user", Content: msg})
				continue
			}
			e.emit(Event{Kind: "answer", Text: m.Content})
			if hs := e.untold(first); len(hs) > 0 { // not over: their reports may change the answer
				e.Gate(m.Content, st.Task) // the last answer may not repeat a flag this one has
				e.note("[agent] waiting for %d background agents", len(hs))
				for _, h := range hs {
					<-h.done // ends with ctx too
				}
				continue
			}
			if log := st.Log(); !e.Cfg.Helper && !told && len(e.Tools.Stopped()) == 0 && e.hunted(log[from:]) {
				told = true
				if r := e.openWork(ctx, log[from:]); r != "" {
					e.Gate(m.Content, st.Task)
					e.note("[agent] not finished: something worth a look is still open")
					msgs = append(msgs, model.Msg{Role: "user", Content: r})
					continue
				}
			}
			if !e.Cfg.Helper && investigated(st.Log()[from:]) > 0 {
				var seen strings.Builder
				for _, x := range msgs {
					if x.Role != "assistant" {
						seen.WriteString(x.Content + "\n")
					}
				}
				for _, x := range st.Log() {
					seen.WriteString(x.Out + "\n")
				}
				e.Tools.ReconReport(m.Content, seen.String())
			}
			return msgs, m.Content, "", st.Save()
		}
		callID := func(i int) string {
			if i < len(m.ToolCalls) && m.ToolCalls[i].ID != "" {
				return m.ToolCalls[i].ID
			}
			return fmt.Sprintf("call_%d_%d", st.Steps, i)
		}
		if parallelBatch(e.Tools, calls) { // read-only calls in one reply: run them together
			outs, killed := e.runBatch(ctx, calls)
			for i, out := range outs {
				msgs = append(msgs, model.Msg{Role: "tool", Content: out, ToolCallID: callID(i)})
			}
			if killed {
				return msgs, "", "killed", st.Save()
			}
		} else {
			for i := 0; i < len(calls); i++ {
				c := calls[i]
				if e.Audit.Killed() || ctx.Err() != nil {
					for ; i < len(calls); i++ { // hosted APIs reject a conversation with an unanswered tool call
						msgs = append(msgs, model.Msg{Role: "tool", Content: "(not run: stopped)", ToolCallID: callID(i)})
					}
					return msgs, "", "killed", st.Save()
				}
				if n := slices.IndexFunc(calls[i:], func(c tools.Call) bool { return c.Name != "delegate" }); e.Cfg.Delegate && n != 0 {
					if n < 0 {
						n = len(calls) - i
					}
					for k, out := range e.delegates(ctx, msgs, calls[i:i+n], first) { // in a row: together
						msgs = append(msgs, model.Msg{Role: "tool", Content: out, ToolCallID: callID(i + k)})
					}
					i += n - 1
					continue
				}
				msgs = append(msgs, model.Msg{Role: "tool", Content: e.runCall(ctx, c), ToolCallID: callID(i)})
			}
		}
		if err := st.Save(); err != nil {
			return msgs, "", "", err
		}
		if e.Sup.Repeating() && !final && !look && report() { // what it found so far must not be lost
			last()
			continue
		}
		if e.Sup.Repeating() {
			e.note("[agent] the model repeated the same call 3 times: ending this attempt")
			return msgs, "", "", nil
		}
	}
}

// openWork: what a hunt, or an investigation, would leave open if it ended now; "" for nothing.
func (e *Engine) openWork(ctx context.Context, execs []blackboard.Exec) string {
	if investigated(execs) < reconCalls {
		done := ""
		if from := len(e.State.Log()); e.Cfg.Start != "" && e.askDue(ctx, groundCalls/2) > 0 {
			if d := digest(e.State.Log(), from, false); d != "" {
				done = "[osm] osm asked for what was left, as every account.\n" + d + "\n"
			}
		}
		r := reminder(e.State.Log(), e.Tools.MayGuess())
		if done != "" && r == "" {
			r = "Look at what is new there, then give your full final answer."
		}
		return done + r
	}
	ls, more := e.Tools.ReconOpen(reconWorth, 6)
	if len(ls) == 0 {
		return ""
	}
	if more > 0 {
		ls = append(ls, fmt.Sprintf("and %d more (recon_map)", more))
	}
	return "[osm] These leads are still open:\n  " + strings.Join(ls, "\n  ") + "\nTake the ones that can still change the picture. " +
		"Close those that can't with recon_note and a reason. Then write the report."
}

// reconEnd: the map, for a report that has to be written now.
func (e *Engine) reconEnd() string {
	if v := e.Tools.ReconView(2500); v != "" {
		return "\n\n" + v
	}
	return ""
}

// reconWorth: the score from which a lead is worth holding up the end; a list of plain names is below it.
const (
	reconWorth = 60
	reconNear  = 25 // calls left when it hears what is open: they come ten at a time
	reconCalls = 3  // lookups that make a turn an investigation
)

func investigated(execs []blackboard.Exec) (n int) {
	for _, x := range execs {
		if x.Tool == "recon_lookup" || x.Tool == "recon_probe" || x.Tool == "recon_ports" {
			n++
		}
	}
	return n
}

// hunted: these calls were a hunt with the test accounts or an investigation, not one quick check.
func (e *Engine) hunted(execs []blackboard.Exec) bool {
	if investigated(execs) >= reconCalls || e.Cfg.Start != "" {
		return true
	}
	n := 0
	for _, x := range execs {
		if x.Ran && (x.Tool == "request_as" || x.Tool == "prove_access" || x.Tool == "prove_change") {
			n++
		}
	}
	return n >= huntCalls
}

// Schema: the job's tools, plus delegate when offered.
func (e *Engine) Schema() json.RawMessage {
	s := e.Tools.Schema()
	if !e.Cfg.Delegate {
		return s
	}
	return json.RawMessage(strings.TrimSuffix(string(s), "]") + ", " + delegateSchema(e.Cfg.Agents) + "]")
}

// runCall: supervisor guards, then the tool (scope-checked inside), then the blackboard and the audit log.
// hookCheck: the before hooks' verdict; load only changes the tool list, so it isn't hooked.
func (e *Engine) hookCheck(ctx context.Context, c tools.Call) string {
	if c.Name == "load" {
		return ""
	}
	return e.Hooks.Check(ctx, c.Name, json.RawMessage(c.Args))
}

// parallelBatch: every call only reads, so their order can't matter. Anything that may change something (an edit, a
// write, a shell command not known to be read-only, a POST) runs one at a time, in the order the model gave: two
// edits of one file at once lose one of them.
func parallelBatch(t *tools.Tools, calls []tools.Call) bool {
	return len(calls) > 1 && !slices.ContainsFunc(calls, func(c tools.Call) bool { return !t.Independent(c) })
}

// prepCall is the stateful front half of a call: supervisor guards, parse errors, before hooks. out is the
// model's answer when the call must not run (run=false); the bookkeeping (State.Block, audit) happens here,
// in call order, before any execution starts.
func (e *Engine) prepCall(ctx context.Context, c tools.Call) (out string, run bool) {
	if why := e.Sup.Before(c.Name, c.Args); why != "" {
		e.State.Block(c.Args, why)
		e.Audit.Write("refuse", map[string]any{"tool": c.Name, "args": c.Args, "reason": why})
		return why, false
	}
	if c.Err != "" {
		return c.Err, false
	}
	if why := e.hookCheck(ctx, c); why != "" {
		e.State.Block(c.Args, why)
		e.Audit.Write("hook", map[string]any{"tool": c.Name, "args": c.Args, "reason": why})
		return "(not run: blocked by a hook: " + why + ")", false
	}
	// before it runs: a crash mid-command must not leave it unrecorded
	if err := e.Audit.Write("call", map[string]any{"tool": c.Name, "args": c.Args}); err != nil {
		return "(not run: the audit log can't be written: " + err.Error() + ")", false
	}
	return "", true
}

// runExec is the stateless middle: the tool itself plus the after hooks. No blackboard, audit or
// supervisor state, so it is safe to run concurrently.
func (e *Engine) runExec(ctx context.Context, c tools.Call) (r tools.Result, out string) {
	if live := e.Cfg.Live; live != nil {
		ctx = tools.WithLive(ctx, func() io.WriteCloser { return live(c) })
	}
	r = e.exec(ctx, c)
	out = r.Out
	if c.Name != "load" {
		if note := e.Hooks.Note(ctx, c.Name, json.RawMessage(c.Args), r.Out); note != "" {
			out += "\n[hook] " + note
		}
	}
	return r, out
}

// recordCall is the stateful back half: blackboard, audit, supervisor nudges, screen. Sequential, in call
// order, so exec ids and the audit log read exactly like the sequential path.
func (e *Engine) recordCall(c tools.Call, r tools.Result, out string) string {
	if r.Blocked != "" {
		e.State.Block(r.Input, r.Blocked)
		e.Audit.Write("block", map[string]any{"tool": c.Name, "input": r.Input, "reason": r.Blocked})
	} else {
		x := e.State.AddExec(c.Name, r.Input, r.Out, r.Ran)
		e.Audit.Write("exec", map[string]any{"id": x.ID, "tool": c.Name, "input": r.Input, "sha256": x.SHA256, "ran": r.Ran})
		for _, v := range append([]*evidence.Verdict{r.Verdict}, r.Also...) {
			if v == nil {
				continue
			}
			v.ExecID = x.ID
			if v.OK && !e.State.Proven(v.Claim) {
				e.record(*v)
			} else if !v.OK { // a check that works isn't a finding: logged, not shown as one
				e.Audit.Write("verdict", map[string]any{"claim": v.Claim, "ok": false, "exec_id": v.ExecID, "reason": v.Reason})
			}
		}
	}
	out, _ = e.Sup.After(c.Name, c.Args, out)
	out += e.Tools.Sign(r) + e.Tools.Bugs(c.Name, r)
	e.emit(Event{Kind: "tool", Tool: c.Name, Args: c.Args, Out: out, Result: r})
	return out
}

// runCall: prep, exec, record, one call at a time.
func (e *Engine) runCall(ctx context.Context, c tools.Call) string {
	out, run := e.prepCall(ctx, c)
	if !run {
		out, _ = e.Sup.After(c.Name, c.Args, out)
		e.emit(Event{Kind: "tool", Tool: c.Name, Args: c.Args, Out: out})
		return out
	}
	r, out := e.runExec(ctx, c)
	return e.recordCall(c, r, out)
}

// Call is runCall for an agent outside osm that takes the model's place. One at a time.
func (e *Engine) Call(ctx context.Context, c tools.Call) string {
	ctx, stop := e.Audit.Watch(ctx) // the kill switch also ends a call that is under way
	defer stop()
	if e.Audit.Killed() || ctx.Err() != nil {
		return "(not run: stopped)"
	}
	out := e.runCall(ctx, c)
	if err := e.State.Save(); err != nil {
		e.note("[agent] the state can't be saved: %v", err)
	}
	return out
}

// Check is what Turn and Run do with a final reply, for such an agent: which flags are proven, and what a hunt leaves open.
func (e *Engine) Check(ctx context.Context, answer string) string {
	e.Answer = answer
	e.emit(Event{Kind: "answer", Text: answer})
	n := len(e.State.Findings)
	e.Gate(answer, e.State.Task)
	said := "Received."
	if e.Cfg.NoFlagCheck { // a hunt or a review: a report may call proven only what is
		said += " osm has proven:"
		if !slices.ContainsFunc(e.State.Findings[:n], func(v evidence.Verdict) bool { return v.OK }) {
			said += " nothing."
		}
		for _, v := range e.State.Findings[:n] {
			if v.OK {
				said += "\n- " + v.Claim
			}
		}
	}
	for _, v := range e.State.Findings[n:] {
		if v.OK {
			said += fmt.Sprintf("\nAccepted: %s (seen in call %s).", v.Claim, v.ExecID)
		} else {
			said += fmt.Sprintf("\nNot accepted: %s %s. Don't guess: keep investigating, or say that you haven't found it.", v.Claim, v.Reason)
		}
	}
	if e.hunted(e.State.Log()) {
		if open := e.openWork(ctx, e.State.Log()); open != "" {
			said += "\n" + open
		}
	}
	if err := e.State.Save(); err != nil {
		said += "\nThe state can't be saved: " + err.Error()
	}
	return said
}

// runBatch runs a parallelBatch: preps in order, execs concurrently, records in order. killed means a
// stop was seen during prep; the started calls still finish, the rest answer "(not run: stopped)".
func (e *Engine) runBatch(ctx context.Context, calls []tools.Call) (outs []string, killed bool) {
	outs = make([]string, len(calls))
	preps := make([]bool, len(calls))
	for i, c := range calls {
		if e.Audit.Killed() || ctx.Err() != nil {
			killed = true
			for ; i < len(calls); i++ {
				outs[i], preps[i] = "(not run: stopped)", false
			}
			break
		}
		outs[i], preps[i] = e.prepCall(ctx, c)
	}
	results := make([]tools.Result, len(calls))
	var wg sync.WaitGroup
	for i, c := range calls {
		if !preps[i] {
			continue
		}
		wg.Add(1)
		go func(i int, c tools.Call) {
			defer wg.Done()
			var out string
			results[i], out = e.runExec(ctx, c)
			outs[i] = out
		}(i, c)
	}
	wg.Wait()
	for i, c := range calls {
		if preps[i] {
			outs[i] = e.recordCall(c, results[i], outs[i])
		}
	}
	return outs, killed
}

// Restore brings back what a saved conversation had: its loaded tools and its last task list, by replaying those
// calls unrecorded (the conversation already holds their results). What no longer loads is skipped.
func (e *Engine) Restore(ctx context.Context, msgs []model.Msg) {
	var last *model.ToolCall
	for _, m := range msgs {
		for i, c := range m.ToolCalls {
			switch c.Function.Name {
			case "load":
				e.exec(ctx, tools.Call{Name: c.Function.Name, Args: c.Function.Arguments})
			case "tasks":
				last = &m.ToolCalls[i]
			}
		}
	}
	if last != nil {
		e.setTasks(last.Function.Arguments)
	}
}

// exec runs one call: the task list here (it is the engine's state, and never asks), the rest in the tools.
func (e *Engine) exec(ctx context.Context, c tools.Call) tools.Result {
	if c.Name != "tasks" || e.Tools.Extra == nil {
		return e.Tools.Call(ctx, c.Name, c.Args)
	}
	if msg := e.Tools.NotLoaded(c.Name); msg != "" {
		return tools.Result{Out: msg, Input: c.Args}
	}
	return e.setTasks(c.Args)
}

// setTasks replaces the task list with a tasks call's items.
func (e *Engine) setTasks(args string) tools.Result {
	var a struct {
		Items []blackboard.Task `json:"items"`
	}
	if json.Unmarshal([]byte(args), &a) != nil || a.Items == nil {
		return tools.Result{Out: `tasks needs {"items": [{"text": "...", "done": false}]}`, Input: args}
	}
	e.State.SetTasks(a.Items)
	return tools.Result{Out: cmp.Or(e.State.TaskList(), "task list cleared"), Input: args}
}

// compact replaces old history with the task + state summary; keepLast keeps the latest assistant turn and
// its tool results (what the model is working on right now).
func (e *Engine) compact(msgs []model.Msg, keepLast bool) []model.Msg {
	out := []model.Msg{{Role: "user", Content: e.State.Task + "\n\n" + e.past()}}
	out[0].Content += e.reconEnd()                 // it holds more than the summary, and newer
	if len(msgs) > 0 && msgs[0].Role == "system" { // the chat's identity line stays
		out = append([]model.Msg{msgs[0]}, out...)
	}
	if keepLast {
		for k := len(msgs) - 1; k > 0; k-- {
			if msgs[k].Role == "assistant" {
				return append(out, msgs[k:]...)
			}
		}
	}
	return out
}

// clearOld returns msgs with old tool output cut to its first clearHead chars, and how many it cut: every output
// but the newest keepOutputs, except short ones, helpers' reports (costly to get again) and load/tasks results
// (/resume rebuilds loaded tools and the task list from those). Every step resends the whole history, so this is most of a long session's tokens; the whole
// output stays in a file (kept). It cuts only when that frees need chars or more: each cut changes
// the prompt's start, which a server's prompt cache must then process again. msgs itself is left as is.
func clearOld(msgs []model.Msg, need int, kept func(string) string) ([]model.Msg, int) {
	name := map[string]string{}
	for _, m := range msgs {
		for _, c := range m.ToolCalls {
			name[c.ID] = c.Function.Name
		}
	}
	var cut []int
	freed, seen := 0, 0
	for i := len(msgs) - 1; i >= 0; i-- {
		m := msgs[i]
		if m.Role != "tool" {
			continue
		}
		if seen++; seen <= keepOutputs || len(m.Content) < 4*clearHead || strings.HasSuffix(m.Content, cleared) ||
			slices.Contains([]string{"load", "tasks", "delegate"}, name[m.ToolCallID]) {
			continue
		}
		cut, freed = append(cut, i), freed+len(m.Content)-clearHead
	}
	if freed < need {
		return msgs, 0
	}
	out := slices.Clone(msgs)
	for _, i := range cut {
		whole, head := out[i].Content, gist(out[i].Content)
		out[i].Content = fmt.Sprintf("%s\n[%d more chars in %s%s", head, len(whole)-len(head), cmp.Or(kept(whole), "a new run of it"), cleared)
	}
	return out, len(cut)
}

// gist is what a cleared output keeps: its start, and the lines that say who can read what.
func gist(s string) string {
	r := []rune(s)
	head := string(r[:min(len(r), clearHead)])
	facts := strings.Join(slices.Concat(sweepRE.FindAllString(s, -1), provenRE.FindAllString(s, -1)), "\n")
	if facts == "" {
		return head
	}
	r = []rune(facts)
	return string(r[:min(len(r), 5*clearHead)])
}

// cleared ends a cut output (and marks it as cut).
const cleared = ", cleared to save context]"

func chars(msgs []model.Msg) int {
	n := 0
	for _, m := range msgs {
		n += len(m.Content) + len(m.Reasoning)
		for _, c := range m.ToolCalls {
			n += len(c.Function.Arguments)
		}
	}
	return n
}

// cut stops a degenerate repetition (the 1.7B can emit """... for 2048 tokens).
func cut(s string) string {
	if supervisor.Looping(s) {
		return string([]rune(s)[:800]) + "\n[stopped: the model was repeating itself]"
	}
	return s
}
