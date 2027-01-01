package loop

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"osm/internal/model"
	"osm/internal/supervisor"
	"osm/internal/term"
	"osm/internal/tools"
)

// Helpers (the delegate tool): agents with a context of their own that work on a sub-task and hand back a report.
// They run at the same time, in the main agent's jail, scope, /mode and plan mode, and log to its blackboard and
// audit log. Each has its own guards and caps, so a job is bounded by its own caps plus maxHelpers times these.
const (
	maxHelpers   = 8 // started per job, or twice Cfg.AtOnce if that is more
	atOnce       = 4 // running, when Cfg.AtOnce doesn't say; the others wait
	helperSteps  = 20
	helperCalls  = 40
	helperTokens = 60000 // generated
	nearSteps    = 5     // left when a helper is told to finish
	nearCalls    = 10
)

func delegateSchema(kinds []tools.Agent) string {
	agent := ""
	if len(kinds) > 0 {
		var names, about []string
		for _, k := range kinds {
			if k.Name == "general" { // what leaving agent out means
				continue
			}
			names, about = append(names, k.Name), append(about, k.Name+": "+cmp.Or(k.Desc, "no description"))
		}
		enum, _ := json.Marshal(names)
		desc, _ := json.Marshal("a kind of helper; leave it out for a general one. " + strings.Join(about, "; "))
		agent = `"agent": {"type": "string", "enum": ` + string(enum) + `, "description": ` + string(desc) + `}, `
	}
	return `{"type": "function", "function": {"name": "delegate", "description": "Hand a self-contained sub-task to a helper with a fresh context and the same tools; you get back only its short report. Use it for long explorations whose details you won't need. Several delegate calls in one reply run at the same time: split independent work that way.", "parameters": {"type": "object", "properties": {"title": {"type": "string", "description": "3 to 6 words, shown to the user"}, "task": {"type": "string", "description": "what to do and what to report, with every detail it needs: it sees nothing of this conversation"}, ` + agent + `"background": {"type": "boolean", "description": "true: go on working, its report reaches you when it is done"}}, "required": ["task"]}}}`
}

// HelperModel is the model a kind of helper asks for, ready to use. Err: why it can't be.
type HelperModel struct {
	Client *model.Client
	Ctx    int
	Err    string
}

// Helper is one helper as the screen shows it. Status: waiting | running | done | failed | stopped.
type Helper struct {
	ID                   int
	Title, Kind, Task    string // Kind: the tools.Agent it is, "" = general
	Status, Report       string
	Model                string // its own; "" = the main agent's
	Steps, Tokens, Calls int    // Tokens: its context, the last prompt and reply
	Start                time.Time
	Took                 time.Duration // so far, while it runs
	Log                  []Event       // its tool calls
}

type helper struct {
	Helper
	args       string
	background bool
	told       bool // its report is in the main conversation
	cancel     context.CancelFunc
	done       chan struct{}
}

func (h *helper) ended() bool {
	select {
	case <-h.done:
		return true
	default:
		return false
	}
}

// Helpers: this conversation's helpers, oldest first.
func (e *Engine) Helpers() []Helper {
	e.crewMu.Lock()
	defer e.crewMu.Unlock()
	var out []Helper
	for _, h := range e.crew {
		s := h.Helper
		if s.Status == "running" {
			s.Took = time.Since(s.Start)
		}
		out = append(out, s)
	}
	return out
}

// StopHelper ends helper id; the main agent is told the user stopped it.
func (e *Engine) StopHelper(id int) error {
	e.crewMu.Lock()
	defer e.crewMu.Unlock()
	if id < 1 || id > len(e.crew) {
		return fmt.Errorf("no agent %d", id)
	}
	if e.crew[id-1].ended() {
		return fmt.Errorf("agent %d already ended", id)
	}
	e.crew[id-1].cancel()
	return nil
}

// startHelper starts the helper a delegate call asks for. first: the job's first helper's index. why: it wasn't started.
func (e *Engine) startHelper(ctx context.Context, msgs []model.Msg, c tools.Call, first int) (h *helper, why string) {
	var a struct {
		Title, Task, Agent string
		Background         bool
	}
	if json.Unmarshal([]byte(c.Args), &a); strings.TrimSpace(a.Task) == "" {
		return nil, `delegate needs {"task": "..."}`
	}
	var kind tools.Agent
	if i := slices.IndexFunc(e.Cfg.Agents, func(k tools.Agent) bool { return k.Name == "general" }); i >= 0 {
		kind = e.Cfg.Agents[i]
	}
	if a.Agent != "" {
		i := slices.IndexFunc(e.Cfg.Agents, func(k tools.Agent) bool { return k.Name == a.Agent })
		if i < 0 {
			return nil, fmt.Sprintf("(not started: no agent called %q; leave agent out for a general helper)", a.Agent)
		}
		kind = e.Cfg.Agents[i]
	}
	if n := max(maxHelpers, 2*e.Cfg.AtOnce); len(e.crew)-first >= n {
		return nil, fmt.Sprintf("(not started: %d helpers already worked on this request; do the rest yourself)", n)
	}
	own, m := HelperModel{}, *e.Model
	if kind.Model != "" {
		if own = e.Cfg.Models[kind.Model]; own.Client == nil {
			return nil, fmt.Sprintf("(not started: its model %s can't be used: %s)", kind.Model, cmp.Or(own.Err, "not set up"))
		}
		m = *own.Client
	}
	if len(e.crew) == first { // none of an earlier job's still runs
		e.slots = make(chan struct{}, cmp.Or(e.Cfg.AtOnce, atOnce))
	}
	slots := e.slots
	title := []rune(strings.Join(strings.Fields(cmp.Or(strings.TrimSpace(a.Title), a.Task)), " "))
	hctx, cancel := context.WithCancel(ctx)
	h = &helper{args: c.Args, background: a.Background, cancel: cancel, done: make(chan struct{}),
		Helper: Helper{ID: len(e.crew) + 1, Title: string(title[:min(len(title), 60)]), Kind: a.Agent, Task: a.Task, Model: kind.Model, Status: "waiting"}}
	// The helper's model and the fallbacks behind it are its own copies: the main agent's show their reply and
	// status on screen, and tell of a takeover there. A helper's reply is still streamed (a long one must not time
	// out), just not shown, and it tells of a takeover through the engine.
	for c := &m; ; c = c.Next {
		c.Busy, c.Stream = nil, func(bool, string) {}
		c.Fell = func(why string) { e.note("[agent] agent %d: %s", h.ID, term.Cut(term.Clean(why), 300)) }
		if c.Next == nil {
			break
		}
		next := *c.Next
		c.Next = &next
	}
	child := &Engine{Model: &m, Tools: e.Tools.Helper(), State: e.State.Helper(a.Task), Audit: e.Audit, Hooks: e.Hooks, Cfg: e.Cfg,
		Sup: &supervisor.Supervisor{Dir: e.Sup.Dir, BlockRepeats: e.Sup.BlockRepeats, Lessons: e.Sup.Lessons, Lists: e.Sup.Lists, MaxCalls: helperCalls, MaxTokens: helperTokens}}
	child.Sup.NewJob()
	child.Cfg.Delegate, child.Cfg.MaxSteps, child.Cfg.Live, child.Cfg.Inbox = false, helperSteps, nil, nil
	child.Cfg.Helper = true
	if own.Ctx > 0 {
		child.Cfg.Ctx, child.Cfg.Reply = own.Ctx, min(8192, own.Ctx/4)
	}
	child.Tools.Plan = child.Tools.Plan || kind.ReadOnly
	child.Cfg.Log = func(ev Event) {
		ev.Sub = h.ID
		e.crewMu.Lock()
		switch ev.Kind {
		case "step":
			h.Steps, h.Tokens = h.Steps+1, ev.Prompt+ev.Gen
		case "tool":
			h.Calls, h.Log = h.Calls+1, append(h.Log, ev)
		}
		e.crewMu.Unlock()
		e.emit(ev)
	}
	task := []model.Msg{{Role: "user", Content: strings.TrimSpace(kind.Prompt+"\n\n"+a.Task) + "\n\nUse the tools as needed, then end with a short report: what you found, with exact values."}}
	if how := child.Tools.OfferPlaybooks(a.Task); how != "" {
		task[0].Content += "\n\n" + how
	}
	if len(msgs) > 0 && msgs[0].Role == "system" {
		task = append([]model.Msg{msgs[0]}, task...)
	}
	e.crewMu.Lock()
	e.crew = append(e.crew, h)
	e.crewMu.Unlock()
	e.note("[agent] agent %d started: %s", h.ID, h.Title)
	go func() {
		defer cancel()
		status, report := "stopped", "(stopped before it started)"
		select {
		case slots <- struct{}{}:
			e.crewMu.Lock()
			h.Status, h.Start = "running", time.Now()
			e.crewMu.Unlock()
			status, report = child.help(hctx, task)
			<-slots
		case <-hctx.Done():
		}
		e.crewMu.Lock()
		if h.Status, h.Report = status, report; !h.Start.IsZero() {
			h.Took = time.Since(h.Start)
		}
		e.crewMu.Unlock()
		close(h.done)
	}()
	return h, ""
}

// help runs the helper's turn to its report.
func (e *Engine) help(ctx context.Context, msgs []model.Msg) (status, report string) {
	defer func() { // whatever it wrote or didn't, its requests and proofs are not lost
		log := e.State.Log()
		for _, v := range e.State.Findings {
			if v.OK {
				report += "\n\nProven by osm: " + v.Claim
			}
		}
		if r := record(log); r != "" {
			report += "\n\n" + r
		} else if status == "failed" && len(log) > 0 {
			report += "\n\n" + e.State.Summary(1500)
		}
	}()
	defer func() { // a bug here must not take the session down with it
		if p := recover(); p != nil {
			status, report = "failed", fmt.Sprintf("(the helper failed: an osm error: %v)", p)
		}
	}()
	out, report, stop, err := e.Turn(ctx, msgs)
	if err == nil && strings.TrimSpace(report) == "" && stop != "killed" { // out of steps or calls: what it found is still worth a report
		_, report, stop, err = e.LastWord(ctx, out, "write your report now, with what you found so far and what is left.")
	}
	switch {
	case ctx.Err() != nil || stop == "killed":
		return "stopped", "(stopped by the user before it could report)"
	case err != nil:
		return "failed", "(the helper failed: " + err.Error() + ")"
	case strings.TrimSpace(report) == "":
		return "failed", "(the helper ended without a report" + map[bool]string{true: ": " + stop, false: ""}[stop != ""] + ")"
	case utf8.RuneCountInString(report) > tools.MaxOut:
		report = string([]rune(report)[:tools.MaxOut]) + "\n... [report cut]"
	}
	return "done", report
}

// LastWord gets the reply still due from a turn that ran out of steps or calls; no tool runs any more. The next job
// must set MaxSteps again.
func (e *Engine) LastWord(ctx context.Context, msgs []model.Msg, ask string) (out []model.Msg, answer, stop string, err error) {
	e.Sup.Close()
	e.Cfg.MaxSteps = 1
	return e.Turn(ctx, append(msgs, model.Msg{Role: "user", Content: "You are out of steps or tool calls. Call no more tools: " + ask}))
}

// delegates runs a reply's delegate calls together and returns each one's answer: the report, or for a background
// helper that it started.
func (e *Engine) delegates(ctx context.Context, msgs []model.Msg, calls []tools.Call, first int) []string {
	outs := make([]string, len(calls))
	hs := make([]*helper, len(calls))
	for i, c := range calls {
		if hs[i], outs[i] = e.startHelper(ctx, msgs, c, first); hs[i] != nil && hs[i].background {
			outs[i] = fmt.Sprintf("agent %d started in the background. Its report reaches you by itself. Go on with other work, not its task; with nothing left to do, just reply: you get the report then. Never sleep or poll for it.", hs[i].ID)
		}
	}
	for i, h := range hs {
		if h != nil && !h.background {
			<-h.done // ends with ctx too
			outs[i] = e.report(h)
		}
	}
	return outs
}

// report logs and shows an ended helper's report.
func (e *Engine) report(h *helper) string {
	h.told = true
	e.Audit.Write("delegate", map[string]any{"id": h.ID, "task": h.Task, "model": h.Model, "status": h.Status, "report": h.Report})
	e.note("[agent] agent %d %s: %d tool calls, %.0fs", h.ID, h.Status, h.Calls, h.Took.Seconds())
	e.emit(Event{Kind: "tool", Tool: "delegate", Args: h.args, Out: h.Report})
	return h.Report
}

// untold: the job's background helpers whose report the main agent hasn't seen.
func (e *Engine) untold(first int) []*helper {
	return slices.DeleteFunc(slices.Clone(e.crew[first:]), func(h *helper) bool { return !h.background || h.told })
}

// reports: what the background helpers that ended since the last step found, as one message; "" if none did.
func (e *Engine) reports(first int) string {
	var b strings.Builder
	for _, h := range e.untold(first) {
		if h.ended() {
			fmt.Fprintf(&b, "[agent %d, %s] %s\n%s\n\n", h.ID, h.Status, h.Title, e.report(h))
		}
	}
	return strings.TrimSpace(b.String())
}

// stopHelpers ends what still runs of the job's helpers: the turn is over, nobody would read their reports.
func (e *Engine) stopHelpers(first int) {
	for _, h := range e.crew[first:] {
		h.cancel()
		<-h.done
	}
}
