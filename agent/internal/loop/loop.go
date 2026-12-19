// Package loop is the agent cycle (port of scripts/qwen_agent.py's CTF loop): model -> tool calls (supervised,
// scope-checked, jailed) -> blackboard + audit -> evidence gate on the final answer, with fresh attempts.
package loop

import (
	"context"
	"fmt"
	"io"
	"strings"

	"osm/internal/audit"
	"osm/internal/blackboard"
	"osm/internal/evidence"
	"osm/internal/model"
	"osm/internal/supervisor"
	"osm/internal/tools"
)

type Config struct {
	Named    bool // the task names the flag format, so the model's wrapper is kept
	MaxSteps int  // model turns with tool calls per attempt (push-backs and refused repeats don't count)
	Attempts int  // fresh attempts when one ends without an accepted flag
	Ctx      int  // the model server's context window, in tokens
	Think    bool
	Log      io.Writer // progress for people; nil = quiet
}

type Engine struct {
	Model *model.Client
	Tools *tools.Tools
	State *blackboard.State
	Audit *audit.Log
	Sup   *supervisor.Supervisor
	Cfg   Config
}

const (
	replyRoom    = 2048 // tokens kept free for the reply (= max new tokens)
	summaryChars = 4000 // state summary size when it replaces old history
)

// say logs progress for the operator. Tool output and model text are untrusted: control characters (terminal
// escapes like OSC 52 clipboard writes) are shown as '?'.
func (e *Engine) say(format string, a ...any) {
	if e.Cfg.Log == nil {
		return
	}
	s := strings.Map(func(r rune) rune {
		if r != '\n' && r != '\t' && (r < 0x20 || r == 0x7f || r >= 0x80 && r < 0xa0) {
			return '?'
		}
		return r
	}, fmt.Sprintf(format, a...))
	fmt.Fprintln(e.Cfg.Log, s)
}

// Run works the task until a flag passes the gate, the attempts run out, a cap or the kill switch stops it, or
// ctx is cancelled. Status: solved | unsolved | killed | error. The state is saved after every step.
func (e *Engine) Run(ctx context.Context) (string, error) {
	st := e.State
	e.Audit.Write("start", map[string]any{"task": st.Task, "scope": st.Scope, "assets": st.Assets, "attempt": st.Attempt})
	p := model.Params{Temperature: 0.7, TopP: 0.8, TopK: 20, MaxTokens: replyRoom, Think: e.Cfg.Think}
	if e.Cfg.Think {
		p.Temperature, p.TopP = 0.6, 0.95
	}
	resumed := len(st.Execs) > 0
	for {
		answer, stop, err := e.attempt(ctx, p, resumed)
		resumed = false
		if err != nil {
			e.finish("error", err.Error())
			return "error", err
		}
		if stop == "killed" {
			return e.finish("killed", "kill switch or interrupt")
		}
		solved := false
		for _, v := range evidence.VerifyFlags(answer, st.Task, st.Obs(), e.Cfg.Named) {
			e.record(v) // every verdict, accepted or not, before deciding
			solved = solved || v.OK
		}
		if solved {
			return e.finish("solved", "")
		}
		if stop != "" || st.Attempt >= e.Cfg.Attempts {
			return e.finish("unsolved", stop)
		}
		st.Attempt++
		e.Sup.NewAttempt()
		e.say("[agent] no accepted flag: fresh attempt %d/%d", st.Attempt, e.Cfg.Attempts)
	}
}

func (e *Engine) finish(status, reason string) (string, error) {
	e.State.Status = status
	e.Audit.Write("end", map[string]any{"status": status, "reason": reason})
	e.say("[agent] %s %s", status, reason)
	return status, e.State.Save()
}

func (e *Engine) record(v evidence.Verdict) {
	e.State.Findings = append(e.State.Findings, v)
	e.Audit.Write("verdict", map[string]any{"claim": v.Claim, "given": v.Given, "ok": v.OK, "exec_id": v.ExecID, "reason": v.Reason})
	if v.OK {
		e.say("[gate] accepted %s (proof %s)", v.Claim, v.ExecID)
	} else {
		e.say("[gate] rejected %s: %s", v.Claim, v.Reason)
	}
}

// attempt runs one episode. answer: the final reply ("" if none). stop: "killed", a cap reason, or "".
func (e *Engine) attempt(ctx context.Context, p model.Params, resumed bool) (answer, stop string, err error) {
	st := e.State
	task := st.Task
	if resumed { // the chat is gone; the blackboard is the memory
		task += "\n\n" + st.Summary(summaryChars)
	}
	msgs := []model.Msg{{Role: "user", Content: task}}
	checks, lastTotal, since := 0, 0, 0
	for step := 0; ; step++ {
		if step >= e.Cfg.MaxSteps+checks+e.Sup.Blocked || step >= e.Cfg.MaxSteps+6 {
			e.say("[agent] step limit (%d) reached without a final answer", e.Cfg.MaxSteps)
			return "", "", nil
		}
		if e.Audit.Killed() || ctx.Err() != nil {
			return "", "killed", nil
		}
		if r := e.Sup.Stop(); r != "" {
			return "", r, nil
		}
		if lastTotal+chars(msgs[since:])/2 > e.Cfg.Ctx-replyRoom { // ~2 chars/token: conservative for junk output
			msgs, lastTotal, since = e.compact(msgs, true), 0, 0
			e.say("[agent] context nearly full: old turns replaced by the state summary")
		}
		rep, err := e.Model.Chat(ctx, msgs, tools.Schemas, p)
		if err != nil && ctx.Err() == nil && strings.Contains(err.Error(), "context") {
			msgs = e.compact(msgs, false) // overflow despite the estimate: task + summary only, once
			rep, err = e.Model.Chat(ctx, msgs, tools.Schemas, p)
		}
		if err != nil {
			if ctx.Err() != nil {
				return "", "killed", nil
			}
			return "", "", err
		}
		e.Sup.Spend(rep.GenTokens)
		m := rep.Msg
		m.Content, m.Reasoning = cut(m.Content), cut(m.Reasoning)
		var calls []tools.Call
		for _, c := range m.ToolCalls {
			calls = append(calls, tools.Call{Name: c.Function.Name, Args: c.Function.Arguments})
		}
		if len(calls) == 0 { // the server left a <tool_call> unparsed: parse it ourselves
			calls = tools.TextCalls(m.Content)
		}
		msgs = append(msgs, model.Msg{Role: "assistant", Content: m.Content, Reasoning: m.Reasoning, ToolCalls: m.ToolCalls})
		lastTotal, since = rep.PromptTokens+rep.GenTokens, len(msgs)
		st.Steps++
		e.say("[step %d] %d+%d tokens", st.Steps, rep.PromptTokens, rep.GenTokens)
		if len(calls) == 0 {
			var bad []evidence.Verdict
			for _, v := range evidence.VerifyFlags(m.Content, "", st.Obs(), e.Cfg.Named) {
				if !v.OK {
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
				e.say("[verifier] %s", msg)
				msgs = append(msgs, model.Msg{Role: "user", Content: msg})
				continue
			}
			e.say("[answer] %s", m.Content)
			return m.Content, "", st.Save()
		}
		for i, c := range calls {
			if e.Audit.Killed() || ctx.Err() != nil {
				return "", "killed", nil
			}
			id := fmt.Sprintf("call_%d_%d", st.Steps, i)
			if i < len(m.ToolCalls) && m.ToolCalls[i].ID != "" {
				id = m.ToolCalls[i].ID
			}
			msgs = append(msgs, model.Msg{Role: "tool", Content: e.runCall(ctx, c), ToolCallID: id})
		}
		if err := st.Save(); err != nil {
			return "", "", err
		}
		if e.Sup.Repeating() {
			e.say("[agent] the model repeated the same call 3 times: ending this attempt")
			return "", "", nil
		}
	}
}

// runCall: supervisor guards, then the tool (scope-checked inside), then the blackboard and the audit log.
func (e *Engine) runCall(ctx context.Context, c tools.Call) string {
	var out string
	if why := e.Sup.Before(c.Name, c.Args); why != "" {
		e.State.Block(c.Args, why)
		e.Audit.Write("refuse", map[string]any{"tool": c.Name, "args": c.Args, "reason": why})
		out = why
	} else if c.Err != "" {
		out = c.Err
	} else {
		r := e.Tools.Call(ctx, c.Name, c.Args)
		if r.Blocked != "" {
			e.State.Block(r.Input, r.Blocked)
			e.Audit.Write("block", map[string]any{"tool": c.Name, "input": r.Input, "reason": r.Blocked})
		} else {
			x := e.State.AddExec(c.Name, r.Input, r.Out, r.Ran)
			e.Audit.Write("exec", map[string]any{"id": x.ID, "tool": c.Name, "input": r.Input, "sha256": x.SHA256, "ran": r.Ran})
		}
		out = r.Out
	}
	out, _ = e.Sup.After(c.Name, c.Args, out)
	e.say("[%s] %s\n  -> %.300s", c.Name, c.Args, out)
	return out
}

// compact replaces old history with the task + state summary; keepLast keeps the latest assistant turn and
// its tool results (what the model is working on right now).
func (e *Engine) compact(msgs []model.Msg, keepLast bool) []model.Msg {
	out := []model.Msg{{Role: "user", Content: e.State.Task + "\n\n" + e.State.Summary(summaryChars)}}
	if keepLast {
		for k := len(msgs) - 1; k > 0; k-- {
			if msgs[k].Role == "assistant" {
				return append(out, msgs[k:]...)
			}
		}
	}
	return out
}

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
