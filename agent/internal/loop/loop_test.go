package loop

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"osm/internal/hooks"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"osm/internal/audit"
	"osm/internal/blackboard"
	"osm/internal/model"
	"osm/internal/scope"
	"osm/internal/supervisor"
	"osm/internal/tools"
)

// fakeModel answers each request with the next scripted assistant message and records what it was sent.
type fakeModel struct {
	mu      sync.Mutex
	replies []string // assistant message JSON
	usage   int      // prompt_tokens to report
	finish  string   // finish_reason to report
	reqs    []map[string]any
}

func (f *fakeModel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var req map[string]any
	json.NewDecoder(r.Body).Decode(&req)
	f.reqs = append(f.reqs, req)
	msg := `{"role":"assistant","content":"I give up."}`
	if len(f.replies) > 0 {
		msg, f.replies = f.replies[0], f.replies[1:]
	}
	w.Write([]byte(fmt.Sprintf(`{"choices":[{"message":%s,"finish_reason":%q}],"usage":{"prompt_tokens":%d,"completion_tokens":20}}`, msg, f.finish, f.usage)))
}

func shellCall(cmd string) string {
	args, _ := json.Marshal(map[string]string{"command": cmd})
	b, _ := json.Marshal(map[string]any{"role": "assistant", "content": "", "tool_calls": []any{
		map[string]any{"id": "c1", "type": "function", "function": map[string]any{"name": "run_shell", "arguments": string(args)}}}})
	return string(b)
}

func answer(text string) string {
	b, _ := json.Marshal(map[string]string{"role": "assistant", "content": text})
	return string(b)
}

type rig struct {
	eng   *Engine
	fake  *fakeModel
	dir   string
	run   string
	log   bytes.Buffer
	state *blackboard.State
}

func newRig(t *testing.T, replies ...string) *rig {
	t.Helper()
	if !tools.JailWorks() {
		t.Skip("bubblewrap not usable here")
	}
	r := &rig{fake: &fakeModel{replies: replies}, dir: t.TempDir(), run: t.TempDir()}
	os.WriteFile(filepath.Join(r.dir, "cipher.txt"), []byte("T1NNe2luX3RoZV9ib3h9\n"), 0o644)
	srv := httptest.NewServer(r.fake)
	t.Cleanup(srv.Close)
	sc, _ := scope.Parse("127.0.0.0/8,::1,localhost")
	al, err := audit.Open(filepath.Join(r.run, "audit.jsonl"), filepath.Join(r.run, "KILL"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { al.Close() })
	task := "CTF challenge (crypto): decode it. Challenge files are in " + r.dir + ", your shell's working directory (cipher.txt). The flag looks like OSM{...}. Use the tools to solve it, then reply with the flag."
	r.state = blackboard.New(filepath.Join(r.run, "state.json"), task, sc.String(), []string{r.dir})
	r.eng = &Engine{
		Model: &model.Client{URL: srv.URL},
		Tools: &tools.Tools{Box: tools.Box{Dir: r.dir, Home: t.TempDir(), Timeout: 10 * time.Second}, Scope: sc},
		State: r.state, Audit: al, Sup: &supervisor.Supervisor{Dir: r.dir, MaxCalls: 60, MaxTokens: 1 << 30},
		Cfg: Config{Named: true, MaxSteps: 10, Attempts: 1, Ctx: 16384, Effort: "high", Log: Text(&r.log)},
	}
	return r
}

func (r *rig) auditKinds(t *testing.T) string {
	b, _ := os.ReadFile(filepath.Join(r.run, "audit.jsonl"))
	var kinds []string
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		var m map[string]any
		json.Unmarshal([]byte(l), &m)
		kinds = append(kinds, m["kind"].(string))
	}
	return strings.Join(kinds, ",")
}

func TestSolveIsGatedAndRecorded(t *testing.T) {
	r := newRig(t, shellCall("base64 -d cipher.txt"), answer("The flag is OSM{in_the_box}"))
	status, err := r.eng.Run(context.Background())
	if err != nil || status != "solved" {
		t.Fatalf("status %q err %v\n%s", status, err, r.log.String())
	}
	l, err := blackboard.Load(filepath.Join(r.run, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if l.Status != "solved" || len(l.Execs) != 1 || len(l.Findings) != 1 || !l.Findings[0].OK || l.Findings[0].ExecID != "e1" {
		t.Fatalf("state: %+v", l)
	}
	if k := r.auditKinds(t); k != "start,call,exec,verdict,end" {
		t.Fatalf("audit kinds %s", k)
	}
	// the tool result went back as a tool message tied to the call id
	msgs := r.fake.reqs[1]["messages"].([]any)
	last := msgs[len(msgs)-1].(map[string]any)
	if last["role"] != "tool" || last["content"] != "OSM{in_the_box}" || last["tool_call_id"] != "c1" {
		t.Fatalf("tool message %v", last)
	}
	if r.fake.reqs[0]["tools"] == nil {
		t.Fatal("tool schemas not sent")
	}
}

// multiCall builds one reply with several run_shell calls, each sleeping a second.
func multiCall(cmds ...string) string {
	calls := []any{}
	for i, cmd := range cmds {
		args, _ := json.Marshal(map[string]string{"command": cmd})
		calls = append(calls, map[string]any{"id": fmt.Sprintf("c%d", i+1), "type": "function",
			"function": map[string]any{"name": "run_shell", "arguments": string(args)}})
	}
	b, _ := json.Marshal(map[string]any{"role": "assistant", "content": "", "tool_calls": calls})
	return string(b)
}

func TestParallelBatchRunsConcurrentAndRecordsInOrder(t *testing.T) {
	r := newRig(t, shellCall("base64 -d cipher.txt"), // decode the flag first, so the gate has proof
		multiCall("cat p1", "cat p2", "cat p3"),
		answer("The flag is OSM{in_the_box}"))
	// each cat blocks on its pipe, and nothing is written until all three are open: one at a time would time out
	for _, p := range []string{"p1", "p2", "p3"} {
		if err := syscall.Mkfifo(filepath.Join(r.dir, p), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	go func() {
		var fs []*os.File
		for _, p := range []string{"p1", "p2", "p3"} {
			f, _ := os.OpenFile(filepath.Join(r.dir, p), os.O_WRONLY, 0)
			fs = append(fs, f)
		}
		for i, s := range []string{"one", "two", "three"} {
			fs[i].WriteString(s)
			fs[i].Close()
		}
	}()
	if status, err := r.eng.Run(context.Background()); err != nil || status != "solved" {
		t.Fatalf("status %q err %v\n%s", status, err, r.log.String())
	}
	l, err := blackboard.Load(filepath.Join(r.run, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Execs) != 4 || l.Execs[1].ID != "e2" || l.Execs[2].ID != "e3" || l.Execs[3].ID != "e4" ||
		l.Execs[1].Out != "one" || l.Execs[2].Out != "two" || l.Execs[3].Out != "three" {
		t.Fatalf("execs in call order: %+v", l.Execs)
	}
	msgs := r.fake.reqs[2]["messages"].([]any) // the third request sees all three tool messages
	if len(msgs) != 7 {
		t.Fatalf("messages: %v", msgs)
	}
	for i, want := range []string{"one", "two", "three"} {
		m := msgs[4+i].(map[string]any)
		if m["role"] != "tool" || m["content"] != want || m["tool_call_id"] != fmt.Sprintf("c%d", i+1) {
			t.Fatalf("tool message %d: %v", i, m)
		}
	}
}

func TestFabricatedFlagIsPushedBackThenRejected(t *testing.T) {
	r := newRig(t, shellCall("cat cipher.txt"), answer("OSM{fake_flag_x}"), answer("I have not found it yet."))
	status, _ := r.eng.Run(context.Background())
	if status != "unsolved" {
		t.Fatalf("status %q", status)
	}
	msgs := r.fake.reqs[2]["messages"].([]any)
	push := msgs[len(msgs)-1].(map[string]any)["content"].(string)
	if !strings.HasPrefix(push, "Check: OSM{fake_flag_x} does not appear in any tool output so far.") {
		t.Fatalf("no verifier push-back: %q", push)
	}
	if len(r.state.Findings) == 0 || r.state.Findings[0].OK || r.state.Findings[0].Claim != "OSM{fake_flag_x}" {
		t.Fatalf("rejected flag not recorded: %+v", r.state.Findings)
	}
}

func TestEveryFinalVerdictIsRecorded(t *testing.T) {
	// the verifier pushes back twice on the unseen second flag; the third answer goes to the final gate
	both := answer("OSM{in_the_box} or maybe OSM{other_guess}")
	r := newRig(t, shellCall("base64 -d cipher.txt"), both, both, both)
	if status, _ := r.eng.Run(context.Background()); status != "solved" {
		t.Fatalf("status %q\n%s", status, r.log.String())
	}
	f := r.state.Findings
	if n := len(f); n < 2 || !f[n-2].OK || f[n-1].Claim != "OSM{other_guess}" || f[n-1].OK {
		t.Fatalf("the final gate dropped the rejected second flag: %+v", f)
	}
}

func TestToolOutputCantDriveTheTerminal(t *testing.T) {
	// a hostile challenge prints an OSC 52 (clipboard write) escape; the operator's log must show it inert
	r := newRig(t, shellCall(`printf '\033]52;c;ZXZpbA==\007hi\n'`), answer("none"))
	r.eng.Run(context.Background())
	if strings.ContainsAny(r.log.String(), "\x1b\x07") {
		t.Fatalf("raw control characters reached the log: %q", r.log.String())
	}
}

func TestScopeBlockIsRecorded(t *testing.T) {
	r := newRig(t, shellCall("curl -s http://evil.com/x"), answer("no flag"))
	r.eng.Run(context.Background())
	msgs := r.fake.reqs[1]["messages"].([]any)
	if out := msgs[len(msgs)-1].(map[string]any)["content"].(string); !strings.Contains(out, "blocked by scope") {
		t.Fatalf("tool output %q", out)
	}
	if len(r.state.Failed) != 1 || len(r.state.Execs) != 0 || !strings.Contains(r.auditKinds(t), "block") {
		t.Fatalf("block not recorded: %+v / %s", r.state.Failed, r.auditKinds(t))
	}
}

func TestKillSwitchStopsBeforeTheModel(t *testing.T) {
	r := newRig(t, shellCall("ls"))
	os.WriteFile(filepath.Join(r.run, "KILL"), nil, 0o600)
	status, _ := r.eng.Run(context.Background())
	if status != "killed" || len(r.fake.reqs) != 0 {
		t.Fatalf("status %q after %d model calls", status, len(r.fake.reqs))
	}
}

func TestResumeStartsFromTheStateSummary(t *testing.T) {
	r := newRig(t, answer("OSM{in_the_box}"))
	r.state.AddExec("run_shell", "base64 -d cipher.txt", "OSM{in_the_box}", true)
	status, _ := r.eng.Run(context.Background())
	first := r.fake.reqs[0]["messages"].([]any)[0].(map[string]any)["content"].(string)
	if !strings.Contains(first, "#e1 run_shell `base64 -d cipher.txt` -> OSM{in_the_box}") {
		t.Fatalf("resume prompt lacks the summary: %q", first)
	}
	if status != "solved" {
		t.Fatalf("evidence from before the resume must count: %q", status)
	}
}

func TestTextToolCallFallback(t *testing.T) {
	r := newRig(t, answer("<tool_call>\n{\"name\": \"run_shell\", \"arguments\": {\"command\": \"base64 -d cipher.txt\"}}\n</tool_call>"),
		answer("OSM{in_the_box}"))
	if status, _ := r.eng.Run(context.Background()); status != "solved" {
		t.Fatalf("status %q\n%s", status, r.log.String())
	}
	// stored as a real call: hosted APIs reject a tool reply whose id no assistant tool_calls entry asked for
	msgs := r.fake.reqs[1]["messages"].([]any)
	asst, tool := msgs[len(msgs)-2].(map[string]any), msgs[len(msgs)-1].(map[string]any)
	calls, _ := asst["tool_calls"].([]any)
	if len(calls) != 1 || calls[0].(map[string]any)["id"] != tool["tool_call_id"] || strings.Contains(fmt.Sprint(asst["content"]), "<tool_call>") {
		t.Fatalf("assistant %v\ntool %v", asst, tool)
	}
	fn := calls[0].(map[string]any)["function"].(map[string]any)
	if fn["name"] != "run_shell" || fn["arguments"] != `{"command":"base64 -d cipher.txt"}` {
		t.Fatalf("call %v", fn)
	}
}

func TestFullContextIsCompacted(t *testing.T) {
	r := newRig(t, shellCall("base64 -d cipher.txt"), answer("OSM{in_the_box}"))
	r.fake.usage = 15000 // near the 16384 window: the next request must be compacted
	r.eng.Run(context.Background())
	first := r.fake.reqs[1]["messages"].([]any)[0].(map[string]any)["content"].(string)
	if !strings.Contains(first, "[State so far") {
		t.Fatalf("second request not compacted: %q", first)
	}
}

func TestRetriesFreshAttempts(t *testing.T) {
	r := newRig(t, shellCall("seq 500"), answer("no idea, maybe base64"), shellCall("base64 -d cipher.txt"), answer("OSM{in_the_box}"))
	r.eng.Cfg.Attempts, r.eng.Tools.Box.Spill = 2, r.eng.Tools.Box.Home
	if status, _ := r.eng.Run(context.Background()); status != "solved" || r.state.Attempt != 2 {
		t.Fatalf("status %q attempt %d", status, r.state.Attempt)
	}
	msgs := r.fake.reqs[2]["messages"].([]any)
	if len(msgs) != 1 {
		t.Fatalf("attempt 2 must start fresh, got %d messages", len(msgs))
	}
	first := msgs[0].(map[string]any)["content"].(string)
	for _, want := range []string{"#e1 run_shell `seq 500`", "no idea, maybe base64", "another way", r.eng.Tools.Box.Spill + "/ID.txt"} {
		if !strings.Contains(first, want) {
			t.Errorf("attempt 2 isn't told %q: %s", want, first)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(r.eng.Tools.Box.Spill, "e1.txt")); !strings.Contains(string(b), "\n499\n") {
		t.Errorf("the whole output isn't in its file: %q", b)
	}
}

func TestTurnContinuesTheConversation(t *testing.T) {
	r := newRig(t, shellCall("ls"), answer("first answer"), answer("second answer"))
	ctx := context.Background()
	out, a1, _, err := r.eng.Turn(ctx, []model.Msg{{Role: "user", Content: "q1"}})
	if err != nil || a1 != "first answer" {
		t.Fatalf("turn 1: %q %v", a1, err)
	}
	_, a2, _, err := r.eng.Turn(ctx, append(out, model.Msg{Role: "user", Content: "q2"}))
	if err != nil || a2 != "second answer" {
		t.Fatalf("turn 2: %q %v", a2, err)
	}
	var got []string
	for _, m := range r.fake.reqs[2]["messages"].([]any) {
		mm := m.(map[string]any)
		got = append(got, fmt.Sprintf("%s:%v", mm["role"], mm["content"]))
	}
	if strings.Join(got, "|") != "user:q1|assistant:|tool:cipher.txt|assistant:first answer|user:q2" {
		t.Fatalf("turn 2 request: %v", got)
	}
}

func TestStopBetweenCallsAnswersEveryCall(t *testing.T) {
	two, _ := json.Marshal(map[string]any{"role": "assistant", "content": "", "tool_calls": []any{
		map[string]any{"id": "a", "type": "function", "function": map[string]any{"name": "run_shell", "arguments": `{"command":"touch KILL"}`}},
		map[string]any{"id": "b", "type": "function", "function": map[string]any{"name": "run_shell", "arguments": `{"command":"ls"}`}}}})
	r := newRig(t, string(two))
	al, err := audit.Open(filepath.Join(r.run, "audit2.jsonl"), filepath.Join(r.dir, "KILL")) // the jail can write the dir
	if err != nil {
		t.Fatal(err)
	}
	defer al.Close()
	r.eng.Audit = al
	out, _, stop, _ := r.eng.Turn(context.Background(), []model.Msg{{Role: "user", Content: "go"}})
	n := len(out)
	// in order: the first call makes the kill file, so the second never runs, and it is still answered
	if stop != "killed" || n < 2 || out[n-2].Role != "tool" || out[n-2].ToolCallID != "a" ||
		out[n-1].ToolCallID != "b" || out[n-1].Content != "(not run: stopped)" {
		t.Fatalf("stop %q, tail %+v", stop, out[max(0, n-2):])
	}
}

func TestEventsAreTyped(t *testing.T) {
	r := newRig(t, shellCall("base64 -d cipher.txt"), answer("The flag is OSM{in_the_box}"))
	var evs []Event
	r.eng.Cfg.Log = func(ev Event) { evs = append(evs, ev) }
	r.eng.Run(context.Background())
	var kinds []string
	for _, ev := range evs {
		kinds = append(kinds, ev.Kind)
		switch ev.Kind {
		case "tool":
			if ev.Tool != "run_shell" || ev.Args != `{"command":"base64 -d cipher.txt"}` || ev.Out != "OSM{in_the_box}" {
				t.Errorf("tool event %+v", ev)
			}
		case "answer":
			if ev.Text != "The flag is OSM{in_the_box}" {
				t.Errorf("answer event %+v", ev)
			}
		case "verdict":
			if !ev.Verdict.OK || ev.Verdict.ExecID != "e1" {
				t.Errorf("verdict event %+v", ev)
			}
		case "step":
			if ev.Step < 1 || ev.Gen != 20 || ev.TPS <= 0 {
				t.Errorf("step event %+v", ev)
			}
		}
	}
	if k := strings.Join(kinds, ","); !strings.HasPrefix(k, "step,tool,step,answer,verdict") {
		t.Fatalf("kinds %s", k)
	}
}

func TestModelIsToldTheRealWorkingDir(t *testing.T) {
	r := newRig(t, answer("nothing to do"))
	r.eng.Run(context.Background())
	b, _ := json.Marshal(r.fake.reqs[0]["tools"])
	if !strings.Contains(string(b), "(working dir "+r.dir+")") {
		t.Fatalf("tools sent: %s", b)
	}
}

func TestCompactKeepsTheSystemMessage(t *testing.T) {
	r := newRig(t)
	msgs := []model.Msg{{Role: "system", Content: "you are OSM"}, {Role: "user", Content: "q"}, {Role: "assistant", Content: "a"}}
	for _, keep := range []bool{true, false} {
		if out := r.eng.compact(msgs, keep); out[0].Role != "system" || out[1].Role != "user" {
			t.Fatalf("keepLast=%v: %+v", keep, out)
		}
	}
}

func TestReplyTokensAndCutNote(t *testing.T) {
	r := newRig(t, answer("nothing to do"))
	r.eng.Run(context.Background())
	if got := r.fake.reqs[0]["max_tokens"]; got != float64(2048) {
		t.Fatalf("default reply room %v, want the trained 2048", got)
	}
	r2 := newRig(t, `{"role":"assistant","content":"cut off mid"}`)
	r2.fake.finish = "length"
	r2.eng.Cfg.Reply = 8192
	r2.eng.Turn(context.Background(), []model.Msg{{Role: "user", Content: "q"}})
	if got := r2.fake.reqs[0]["max_tokens"]; got != float64(8192) {
		t.Fatalf("reply room %v, want 8192", got)
	}
	if !strings.Contains(r2.log.String(), "cut at the 8192-token reply limit") {
		t.Fatalf("no note for a cut reply:\n%s", r2.log.String())
	}
}

func TestEachRequestStartsLikeTheLastOne(t *testing.T) {
	// llama-server reuses its KV cache only for the part of a request that matches the previous one: every step
	// must resend the earlier messages unchanged, the same tools and the same settings, then append.
	r := newRig(t, shellCall("ls"), shellCall("cat cipher.txt"), answer("no flag yet"))
	r.eng.Run(context.Background())
	if len(r.fake.reqs) != 3 {
		t.Fatalf("%d requests", len(r.fake.reqs))
	}
	for i := 1; i < len(r.fake.reqs); i++ {
		prev, cur := r.fake.reqs[i-1], r.fake.reqs[i]
		pm, cm := prev["messages"].([]any), cur["messages"].([]any)
		if len(cm) <= len(pm) || !reflect.DeepEqual(cm[:len(pm)], pm) {
			t.Fatalf("request %d rewrites earlier messages:\nwas %v\nnow %v", i, pm, cm[:min(len(pm), len(cm))])
		}
		for k := range prev {
			if k != "messages" && !reflect.DeepEqual(prev[k], cur[k]) {
				t.Fatalf("request %d changes %q: %v -> %v", i, k, prev[k], cur[k])
			}
		}
	}
}

func TestDelegateRunsAHelperWithItsOwnContext(t *testing.T) {
	args, _ := json.Marshal(map[string]string{"task": "decode cipher.txt and report the flag"})
	call, _ := json.Marshal(map[string]any{"role": "assistant", "content": "", "tool_calls": []any{
		map[string]any{"id": "d1", "type": "function", "function": map[string]any{"name": "delegate", "arguments": string(args)}}}})
	r := newRig(t, string(call), shellCall("base64 -d cipher.txt"), answer("report: the flag is OSM{in_the_box}"), answer("OSM{in_the_box}"))
	r.eng.Cfg.Delegate = true
	var subs []Event
	r.eng.Cfg.Log = func(ev Event) {
		if ev.Sub != 0 {
			subs = append(subs, ev)
		}
	}
	msgs := []model.Msg{{Role: "system", Content: "You are OSM."}, {Role: "user", Content: "solve it"}}
	_, ans, _, err := r.eng.Turn(context.Background(), msgs)
	if err != nil || ans != "OSM{in_the_box}" || len(r.fake.reqs) != 4 {
		t.Fatalf("answer %q, err %v, %d requests", ans, err, len(r.fake.reqs))
	}
	tools := func(i int) string { b, _ := json.Marshal(r.fake.reqs[i]["tools"]); return string(b) }
	if !strings.Contains(tools(0), `"delegate"`) || strings.Contains(tools(1), `"delegate"`) {
		t.Fatal("the main model gets delegate, the helper doesn't (no nesting)")
	}
	child, _ := json.Marshal(r.fake.reqs[1]["messages"])
	if strings.Contains(string(child), "solve it") || !strings.Contains(string(child), "You are OSM.") || !strings.Contains(string(child), "decode cipher.txt") {
		t.Fatalf("the helper's context: %s", child)
	}
	last, _ := json.Marshal(r.fake.reqs[3]["messages"])
	if !strings.Contains(string(last), "report: the flag is OSM{in_the_box}") || strings.Contains(string(last), "base64 -d") {
		t.Fatalf("the main context gets the report, not the helper's steps: %s", last)
	}
	if len(subs) == 0 || subs[0].Kind != "step" || len(r.state.Execs) != 1 {
		t.Fatalf("helper events %v, execs %v (the helper's call is on the job's blackboard, for the gate)", subs, r.state.Execs)
	}
}

func TestNoPushBackOutsideFlagJobs(t *testing.T) {
	r := newRig(t, shellCall("base64 -d cipher.txt"), answer("Use body{color:red} for that."))
	r.eng.Cfg.NoFlagCheck = true // a chat message that isn't about flags
	if _, ans, _, _ := r.eng.Turn(context.Background(), []model.Msg{{Role: "user", Content: "css?"}}); ans != "Use body{color:red} for that." || len(r.fake.reqs) != 2 {
		t.Fatalf("answer %q after %d requests", ans, len(r.fake.reqs))
	}
	r.state.Execs[0].Out += "\n{ runtime{version} }"
	r.eng.Gate("The query is runtime{version}. Use body{color:red} for that, OSM{in_the_box} was in the file.", "css?")
	if len(r.state.Findings) != 1 || !r.state.Findings[0].OK { // a find is still reported; CSS isn't a failed flag
		t.Fatalf("findings %+v", r.state.Findings)
	}
}

func TestNoPushBackOnTheTasksOwnText(t *testing.T) {
	// the task says "The flag looks like OSM{...}": repeating it is no guess
	r := newRig(t, shellCall("cat cipher.txt"), answer("Not found yet; it would look like OSM{...}."))
	if _, ans, _, _ := r.eng.Turn(context.Background(), []model.Msg{{Role: "user", Content: r.state.Task}}); !strings.HasPrefix(ans, "Not found yet") || len(r.fake.reqs) != 2 {
		t.Fatalf("answer %q after %d requests", ans, len(r.fake.reqs))
	}
}

func TestOnlyAnOverflowCompactsAndRetries(t *testing.T) {
	for msg, retry := range map[string]bool{
		"the request exceeds the available context size, try increasing it": true, // llama-server
		"This model's maximum context length is 8192 tokens":                true, // OpenAI
		"prompt is too long: 210000 tokens > 200000 maximum":                true, // Anthropic
		"upstream: context deadline exceeded":                               false,
		"context canceled by the proxy":                                     false,
	} {
		n := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if n++; n == 1 {
				w.WriteHeader(400)
				fmt.Fprintf(w, `{"error":{"message":%q}}`, msg)
				return
			}
			w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"short answer"}}]}`))
		}))
		r := newRig(t)
		r.eng.Model = &model.Client{URL: srv.URL}
		_, ans, _, err := r.eng.Turn(context.Background(), []model.Msg{{Role: "user", Content: "q"}})
		srv.Close()
		if retry != (n == 2 && ans == "short answer") || !retry && err == nil {
			t.Errorf("%q: %d requests, answer %q, err %v", msg, n, ans, err)
		}
	}
}

func toolCall(name string, args any) string {
	a, _ := json.Marshal(args)
	b, _ := json.Marshal(map[string]any{"role": "assistant", "content": "", "tool_calls": []any{
		map[string]any{"id": "c1", "type": "function", "function": map[string]any{"name": name, "arguments": string(a)}}}})
	return string(b)
}

func TestTasksReplaceTheList(t *testing.T) {
	items := func(ts ...map[string]any) map[string]any { return map[string]any{"items": ts} }
	r := newRig(t, toolCall("load", map[string]string{"name": "tasks"}),
		toolCall("tasks", items(map[string]any{"text": "a"}, map[string]any{"text": "b", "done": true})),
		toolCall("tasks", items(map[string]any{"text": "c"})), answer("done"))
	r.eng.Tools.Extra = &tools.Extra{}
	if _, _, _, err := r.eng.Turn(context.Background(), []model.Msg{{Role: "user", Content: "plan it"}}); err != nil {
		t.Fatal(err)
	}
	if len(r.state.Tasks) != 1 || r.state.Tasks[0] != (blackboard.Task{Text: "c"}) {
		t.Fatalf("tasks %+v", r.state.Tasks)
	}
	msgs := r.fake.reqs[2]["messages"].([]any)
	last := msgs[len(msgs)-1].(map[string]any)
	if s := fmt.Sprint(last["content"]); last["role"] != "tool" || !strings.Contains(s, "☐ a") || !strings.Contains(s, "☑ b") {
		t.Fatalf("model saw %v", last)
	}
}

func TestRestoreSkipsWhatIsGone(t *testing.T) {
	r := newRig(t)
	r.eng.Tools.Extra = &tools.Extra{}
	var msgs []model.Msg
	for i, c := range []struct {
		name string
		args any
	}{{"load", map[string]string{"name": "nosuch"}}, {"load", map[string]string{"name": "files"}},
		{"tasks", map[string]any{"items": []any{map[string]any{"text": "x"}}}}} {
		var m model.Msg
		json.Unmarshal([]byte(toolCall(c.name, c.args)), &m)
		m.ToolCalls[0].ID = fmt.Sprint(i)
		msgs = append(msgs, m, model.Msg{Role: "tool", ToolCallID: fmt.Sprint(i), Content: "old result"})
	}
	r.eng.Restore(context.Background(), msgs)
	if !r.eng.Tools.Loaded("read") || len(r.state.Tasks) != 1 || r.state.Tasks[0].Text != "x" || len(r.state.Execs) != 0 {
		t.Fatalf("loaded read %v, tasks %+v, execs %d", r.eng.Tools.Loaded("read"), r.state.Tasks, len(r.state.Execs))
	}
}

func TestPlanModeHoldsInTheHelper(t *testing.T) {
	r := newRig(t, toolCall("delegate", map[string]string{"task": "make the file"}), shellCall("echo x > made.txt"),
		answer("helper done"), answer("main done"))
	r.eng.Cfg.Delegate, r.eng.Tools.Plan = true, true
	if _, _, _, err := r.eng.Turn(context.Background(), []model.Msg{{Role: "user", Content: "go"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(r.dir, "made.txt")); err == nil {
		t.Fatal("the helper wrote a file in plan mode")
	}
	msgs := r.fake.reqs[2]["messages"].([]any)
	if last := msgs[len(msgs)-1].(map[string]any); !strings.Contains(fmt.Sprint(last["content"]), "plan mode") {
		t.Fatalf("the helper saw %v", last)
	}
}

func TestHookBlocksBeforeTheJail(t *testing.T) {
	r := newRig(t, shellCall("echo x > f"), answer("done"))
	r.eng.Hooks = hooks.Hooks{"before": {{Tool: "*", Run: "echo no writes; exit 1"}}}
	if _, _, _, err := r.eng.Turn(context.Background(), []model.Msg{{Role: "user", Content: "go"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(r.dir, "f")); err == nil {
		t.Fatal("a blocked call ran")
	}
	if b, _ := json.Marshal(r.fake.reqs[1]["messages"]); !strings.Contains(string(b), "blocked by a hook: hook echo no writes; exit 1: no writes (exit 1)") {
		t.Fatalf("the model saw %s", b)
	}
	if b, _ := os.ReadFile(filepath.Join(r.run, "audit.jsonl")); !strings.Contains(string(b), `"hook"`) {
		t.Fatalf("audit %s", b)
	}
}

// Past half the window, old tool output is cut to its start and the newest 4 stay whole; the caller's messages
// are untouched, load/tasks results and short outputs are kept, and a second pass changes nothing.
func TestOldToolOutputIsCleared(t *testing.T) {
	r := newRig(t, answer("done"))
	msgs := []model.Msg{{Role: "user", Content: "scan it"}}
	call := func(id, name string) model.Msg {
		tc := model.ToolCall{ID: id, Type: "function"}
		tc.Function.Name, tc.Function.Arguments = name, `{}`
		return model.Msg{Role: "assistant", ToolCalls: []model.ToolCall{tc}}
	}
	big := strings.Repeat("port 80 open\n", 250) // 3250 chars
	for i := range 10 {
		id := fmt.Sprintf("c%d", i)
		name := map[int]string{0: "load", 1: "tasks"}[i]
		msgs = append(msgs, call(id, cmp.Or(name, "shell")), model.Msg{Role: "tool", ToolCallID: id, Content: big})
	}
	msgs = append(msgs, call("s", "shell"), model.Msg{Role: "tool", ToolCallID: "s", Content: "short"},
		model.Msg{Role: "user", Content: "go on"})
	before := slices.Clone(msgs)
	if _, a, _, err := r.eng.Turn(context.Background(), msgs); err != nil || a != "done" {
		t.Fatalf("turn: %q %v", a, err)
	}
	if !slices.EqualFunc(msgs, before, func(a, b model.Msg) bool { return a.Content == b.Content }) {
		t.Fatal("the caller's messages were changed")
	}
	var got []string
	for _, m := range r.fake.reqs[0]["messages"].([]any) {
		if m := m.(map[string]any); m["role"] == "tool" {
			c := m["content"].(string)
			got = append(got, map[bool]string{true: "cut", false: fmt.Sprint(len(c))}[strings.HasSuffix(c, cleared)])
		}
	}
	// load, tasks kept; 5 shell outputs cut; the newest 4 (3 big + the short one) whole
	if want := "3250 3250 cut cut cut cut cut 3250 3250 3250 5"; strings.Join(got, " ") != want {
		t.Fatalf("tool outputs sent: %v, want %s", got, want)
	}
	if !strings.Contains(r.log.String(), "5 old tool outputs cut to their start") {
		t.Fatalf("no note: %s", r.log.String())
	}
	once, _ := clearOld(msgs, 1, r.eng.kept)
	if again, n := clearOld(once, 1, r.eng.kept); n != 0 || again[3].Content != once[3].Content {
		t.Fatalf("second pass cut %d more", n)
	}
	if _, n := clearOld(msgs, 1_000_000, r.eng.kept); n != 0 {
		t.Fatal("cut although it frees too little to be worth a cache miss")
	}
}

// A cleared output says where all of it is, unless it didn't come from the target: read from a file, a flag in the
// knowledge base would pass for evidence.
func TestClearedOutputCanBeReadAgain(t *testing.T) {
	r := newRig(t)
	r.eng.Tools.Box.Spill = t.TempDir()
	ran, doc := strings.Repeat("port 80 open\n", 200), strings.Repeat("such as FLAG{example}\n", 200)
	r.state.AddExec("run_shell", "nmap", ran, true)
	r.state.AddExec("knowledge", "flags", doc, false)
	host := filepath.Join(t.TempDir(), "evil.desktop")
	os.Symlink(host, filepath.Join(r.eng.Tools.Box.Spill, "e1.txt")) // a jailed command left it
	defer func() {
		if _, err := os.Stat(host); err == nil {
			t.Error("the output went through a link, out of the jail's folder")
		}
	}()
	msgs := []model.Msg{{Role: "tool", Content: ran + "\n[hint]"}, {Role: "tool", Content: doc}}
	for range keepOutputs {
		msgs = append(msgs, model.Msg{Role: "tool", Content: "new"})
	}
	out, n := clearOld(msgs, 1, r.eng.kept)
	f := filepath.Join(r.eng.Tools.Box.Spill, "e1.txt")
	if n != 2 || !strings.Contains(out[0].Content, " in "+f+cleared) || strings.Contains(out[1].Content, r.eng.Tools.Box.Spill) {
		t.Errorf("%d cut:\n%s\n%s", n, out[0].Content[clearHead:], out[1].Content[clearHead:])
	}
	if p := r.eng.past(); !strings.Contains(p, r.eng.Tools.Box.Spill+"/ID.txt") {
		t.Error(p)
	}
	if b, _ := os.ReadFile(f); string(b) != ran {
		t.Errorf("%d chars, want %d", len(b), len(ran))
	}
	if fs, _ := os.ReadDir(r.eng.Tools.Box.Spill); len(fs) != 1 {
		t.Errorf("%d files, want only the call that ran", len(fs))
	}
}

// Between half and full (8192..14336 tokens here), a cut must be worth the cache miss. 3 old outputs behind 4 big
// new ones free too little, so it waits; 9 old ones are a batch.
// A cleared sweep keeps who could read what, not its first characters.
func TestClearedOutputKeepsTheFacts(t *testing.T) {
	out := "http://t.test/o/6  alice 200, bob 200; bob sees alice's private data\nhttp://t.test/o/{7-9}  alice 404, bob 404\n\n--- as alice: x\n" + strings.Repeat("body ", 500) +
		"\n\n[osm] checked:\nPROVEN: IDOR: bob can read alice's private data at GET http://t.test/o/6\n--- as bob"
	got := gist(out)
	for _, want := range []string{"/o/6  alice 200, bob 200", "/o/{7-9}  alice 404, bob 404", "PROVEN: IDOR: bob can read alice's private data at GET http://t.test/o/6"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in %q", want, got)
		}
	}
	if strings.Contains(got, "body") || gist("plain") != "plain" {
		t.Errorf("%q", got)
	}
}

func TestClearingWaitsForABatch(t *testing.T) {
	for _, c := range []struct {
		sizes []int
		want  string
	}{
		{[]int{2000, 2000, 2000, 4000, 4000, 4000, 4000}, "no cut"},
		{[]int{2000, 2000, 2000, 2000, 2000, 2000, 2000, 2000, 2000, 2000, 2000, 2000, 2000}, "9 old tool outputs cut"},
	} {
		r := newRig(t, answer("done"))
		msgs := []model.Msg{{Role: "user", Content: "scan it"}}
		for i, n := range c.sizes {
			tc := model.ToolCall{ID: fmt.Sprint(i), Type: "function"}
			tc.Function.Name, tc.Function.Arguments = "shell", `{}`
			msgs = append(msgs, model.Msg{Role: "assistant", ToolCalls: []model.ToolCall{tc}},
				model.Msg{Role: "tool", ToolCallID: tc.ID, Content: strings.Repeat("x", n)})
		}
		if est := chars(msgs) / 2; est <= 16384/2 || est > 16384-replyRoom {
			t.Fatalf("%v: estimate %d is outside the band this test is about", c.sizes, est)
		}
		r.eng.Turn(context.Background(), msgs)
		got := "no cut"
		if i := strings.Index(r.log.String(), "old tool outputs cut"); i >= 0 {
			got = r.log.String()[i-2 : i+len("old tool outputs cut")]
		}
		if got != c.want || strings.Contains(r.log.String(), "nearly full") {
			t.Errorf("%v: %q, want %q\n%s", c.sizes, got, c.want, r.log.String())
		}
	}
}

func TestChangingCallsRunInOrder(t *testing.T) {
	r := newRig(t, multiCall("sleep 0.3; echo A > f", "cat f >> g; echo B > f", "cat f"), answer("done"))
	r.eng.Run(context.Background())
	if len(r.state.Execs) != 3 || r.state.Execs[2].Out != "B" {
		t.Fatalf("out of order: %+v", r.state.Execs)
	}
	if b, _ := os.ReadFile(filepath.Join(r.dir, "g")); string(b) != "A\n" {
		t.Fatalf("the second call ran before the first ended: %q", b)
	}
}

func TestNothingRunsUnrecorded(t *testing.T) {
	r := newRig(t, shellCall("touch ran.txt"), answer("done"))
	r.eng.Audit.Close() // as a full disk: writes fail
	r.eng.Run(context.Background())
	if _, err := os.Stat(filepath.Join(r.dir, "ran.txt")); err == nil {
		t.Fatal("a command ran though it couldn't be logged")
	}
}

// A reply cut before it said anything isn't the answer: the model goes on, but not forever.
func TestEmptyCutReplyIsNotTheAnswer(t *testing.T) {
	for cuts, want := range map[int]string{1: "real answer", 5: ""} {
		r, n := newRig(t), 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
			if n++; n <= cuts {
				fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","content":""},"finish_reason":"length"}]}`)
				return
			}
			fmt.Fprintf(w, `{"choices":[{"message":%s,"finish_reason":"stop"}]}`, answer("real answer"))
		}))
		defer srv.Close()
		r.eng.Model.URL, r.eng.Cfg.NoFlagCheck = srv.URL, true
		if _, ans, _, err := r.eng.Turn(context.Background(), []model.Msg{{Role: "user", Content: "hi"}}); ans != want || err != nil || n > 3 {
			t.Fatalf("%d cut: %q, %v after %d requests", cuts, ans, err, n)
		}
	}
}

func TestALookEndsWithItsReport(t *testing.T) { // a small model calls tools until its steps are gone
	r := newRig(t, shellCall("ls"), shellCall("ls -a"), shellCall("ls -l"), answer("Lead: /api/x lists every order."))
	r.eng.Tools.Extra, r.eng.Cfg.MaxSteps = &tools.Extra{Look: true}, 3
	_, got, _, err := r.eng.Turn(context.Background(), []model.Msg{{Role: "user", Content: "look"}})
	if err != nil || got != "Lead: /api/x lists every order." {
		t.Fatalf("answer %q, %v", got, err)
	}
	if n := len(r.fake.reqs); n != 4 || r.fake.reqs[3]["tools"] != nil || r.fake.reqs[2]["tools"] == nil {
		t.Fatalf("%d requests; only the last one goes without tools", n)
	}
	r = newRig(t, shellCall("ls"), shellCall("ls -a"), shellCall("ls -l"), shellCall("ls -R"), answer("late"))
	r.eng.Tools.Extra, r.eng.Cfg.MaxSteps = &tools.Extra{Look: true}, 3
	if r.eng.Turn(context.Background(), []model.Msg{{Role: "user", Content: "look"}}); len(r.fake.reqs) != 4 {
		t.Fatalf("a call in the last reply went on: %d requests", len(r.fake.reqs))
	}
}

func TestAReviewEndsWithItsReport(t *testing.T) { // before, a source review that used up its steps gave nothing
	r := newRig(t, shellCall("ls"), shellCall("ls -a"), answer("a.go:7: no owner check."))
	r.eng.Tools.Extra, r.eng.Cfg.MaxSteps = &tools.Extra{Review: true}, 2
	if _, got, _, err := r.eng.Turn(context.Background(), []model.Msg{{Role: "user", Content: "review"}}); err != nil || got != "a.go:7: no owner check." {
		t.Fatalf("answer %q, %v", got, err)
	}
	r = newRig(t, shellCall("ls"), answer("a.go:7: no owner check."))
	r.eng.Tools.Extra, r.eng.Sup.MaxCalls = &tools.Extra{Review: true}, 1
	if _, got, stop, err := r.eng.Turn(context.Background(), []model.Msg{{Role: "user", Content: "review"}}); err != nil || got != "a.go:7: no owner check." {
		t.Fatalf("at the call limit: answer %q, stop %q, %v", got, stop, err)
	}
}
