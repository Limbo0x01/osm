package loop

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"osm/internal/model"
	"osm/internal/tools"
)

// say answers each request by what its conversation holds: helpers ask at the same time, in any order.
func (r *rig) say(t *testing.T, f func(ctx context.Context, chat string) string) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		var req struct{ Messages json.RawMessage }
		json.NewDecoder(q.Body).Decode(&req)
		msg := f(q.Context(), string(req.Messages))
		fmt.Fprintf(w, `{"choices":[{"message":%s,"finish_reason":"stop"}],"usage":{"prompt_tokens":100,"completion_tokens":20}}`, msg)
	}))
	t.Cleanup(srv.Close)
	r.eng.Model.URL = srv.URL
	r.eng.Cfg.Delegate, r.eng.Cfg.NoFlagCheck = true, true
}

func delegateCalls(args ...string) string {
	var calls []any
	for i, a := range args {
		calls = append(calls, map[string]any{"id": fmt.Sprint("d", i), "type": "function", "function": map[string]any{"name": "delegate", "arguments": a}})
	}
	b, _ := json.Marshal(map[string]any{"role": "assistant", "content": "", "tool_calls": calls})
	return string(b)
}

func (r *rig) turn(ctx context.Context) (string, error) {
	_, ans, _, err := r.eng.Turn(ctx, []model.Msg{{Role: "user", Content: "MAIN"}})
	return ans, err
}

func TestHelpersRunTogether(t *testing.T) {
	r := newRig(t)
	var both sync.WaitGroup
	both.Add(2)
	r.say(t, func(ctx context.Context, chat string) string {
		switch {
		case strings.Contains(chat, "MAIN") && !strings.Contains(chat, "report-"):
			return delegateCalls(`{"title":"one","task":"job-1"}`, `{"task":"job-2"}`)
		case strings.Contains(chat, "MAIN"):
			if strings.Index(chat, "report-1") > strings.Index(chat, "report-2") {
				return answer("reports in the wrong order")
			}
			return answer("done")
		}
		n := map[bool]string{true: "1", false: "2"}[strings.Contains(chat, "job-1")]
		if !strings.Contains(chat, "ran-") {
			met := make(chan struct{}) // both helpers must be here at once
			both.Done()
			go func() { both.Wait(); close(met) }()
			select {
			case <-met:
				return shellCall("echo ran-" + n)
			case <-time.After(10 * time.Second):
				return answer("alone")
			}
		}
		return answer("report-" + n)
	})
	if ans, err := r.turn(context.Background()); ans != "done" || err != nil {
		t.Fatalf("%q, %v, %+v", ans, err, r.eng.Helpers())
	}
	ids := map[string]bool{}
	for _, e := range r.state.Execs {
		ids[e.ID] = true
	}
	if len(r.state.Execs) != 2 || len(ids) != 2 {
		t.Fatalf("both calls in the job's log, an id each: %+v", r.state.Execs)
	}
	if h := r.eng.Helpers(); len(h) != 2 || h[0].Title != "one" || h[1].Title != "job-2" || h[0].Status != "done" || h[0].Calls != 1 || h[0].Steps != 2 {
		t.Fatalf("%+v", h)
	}
}

// The main agent works on while a background helper does, and its answer waits for the report.
func TestBackgroundHelperReportsBack(t *testing.T) {
	r := newRig(t)
	early := make(chan struct{})
	r.say(t, func(ctx context.Context, chat string) string {
		switch {
		case !strings.Contains(chat, "MAIN"):
			<-early // still at work when the main agent answers
			return answer("late-report")
		case strings.Contains(chat, "late-report"):
			return answer("final")
		case strings.Contains(chat, "in the background"):
			time.AfterFunc(200*time.Millisecond, func() { close(early) })
			return answer("too soon")
		}
		return delegateCalls(`{"task":"slow job","background":true}`)
	})
	if ans, err := r.turn(context.Background()); ans != "final" || err != nil {
		t.Fatalf("%q, %v", ans, err)
	}
}

func TestStoppingHelpers(t *testing.T) {
	r := newRig(t)
	hang := make(chan struct{}, 2)
	main := make(chan string, 2)
	r.say(t, func(ctx context.Context, chat string) string {
		if !strings.Contains(chat, "MAIN") {
			hang <- struct{}{}
			<-ctx.Done()
			return answer("never")
		}
		if strings.Contains(chat, "stopped by the user") {
			return answer("went on")
		}
		main <- chat
		return delegateCalls(`{"task":"hangs"}`)
	})
	go func() { <-hang; r.eng.StopHelper(1) }() // one helper: the job goes on
	if ans, err := r.turn(context.Background()); ans != "went on" || err != nil {
		t.Fatalf("%q, %v", ans, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { <-hang; cancel() }() // Esc: the job and its helpers end
	start := time.Now()
	r.turn(ctx)
	if h := r.eng.Helpers(); len(h) != 2 || h[0].Status != "stopped" || h[1].Status != "stopped" || time.Since(start) > 5*time.Second {
		t.Fatalf("%+v", h)
	}
	if r.eng.StopHelper(1) == nil || r.eng.StopHelper(9) == nil {
		t.Fatal("stopped an ended or unknown agent")
	}
}

func TestHelperLimits(t *testing.T) {
	r := newRig(t)
	r.say(t, func(ctx context.Context, chat string) string {
		switch {
		case strings.Contains(chat, "MAIN") && strings.Contains(chat, "not started: 8 helpers"):
			return answer("capped")
		case strings.Contains(chat, "MAIN"):
			var many []string
			for i := 0; i < maxHelpers+1; i++ {
				many = append(many, fmt.Sprintf(`{"task":"loop %d"}`, i))
			}
			return delegateCalls(many...)
		case strings.Contains(chat, "out of steps"):
			return answer("partial report")
		}
		return shellCall(fmt.Sprintf("echo %d", time.Now().UnixNano())) // never answers by itself
	})
	if ans, err := r.turn(context.Background()); ans != "capped" || err != nil {
		t.Fatalf("%q, %v", ans, err)
	}
	for _, h := range r.eng.Helpers() {
		if h.Status != "done" || h.Report != "partial report" || h.Calls != helperSteps {
			t.Errorf("agent %d: %s, %d calls, %q", h.ID, h.Status, h.Calls, h.Report)
		}
	}
}

// A kind's instructions lead the helper's task, a read-only one can't write, and an unknown one doesn't start.
func TestHelperKinds(t *testing.T) {
	r := newRig(t)
	r.eng.Cfg.Agents = []tools.Agent{{Name: "looker", Desc: "only \"looks\"", Prompt: "LOOK-HARD", ReadOnly: true}}
	var refused bool
	r.say(t, func(ctx context.Context, chat string) string {
		switch {
		case strings.Contains(chat, "MAIN") && !strings.Contains(chat, "no agent called"):
			return delegateCalls(`{"task":"job","agent":"looker"}`, `{"task":"job","agent":"nobody"}`)
		case strings.Contains(chat, "MAIN"):
			return answer("done")
		case strings.Contains(chat, "plan mode"):
			refused = strings.Contains(chat, "LOOK-HARD")
			return answer("report")
		}
		return shellCall("touch made.txt")
	})
	if ans, err := r.turn(context.Background()); ans != "done" || err != nil || !refused || len(r.eng.Helpers()) != 1 || r.eng.Tools.Plan {
		t.Fatalf("%q, %v, refused %v, %+v", ans, err, refused, r.eng.Helpers())
	}
	var schema []map[string]any
	if err := json.Unmarshal(r.eng.Schema(), &schema); err != nil || !strings.Contains(string(r.eng.Schema()), `"enum": ["looker"]`) {
		t.Fatalf("%v: %s", err, r.eng.Schema())
	}
}

// Each kind talks to its own model, general.md covers helpers of no kind, and AtOnce bounds how many work together.
func TestHelpersOnOtherModels(t *testing.T) {
	r := newRig(t)
	var mu sync.Mutex
	now, most, asked := 0, 0, 0
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		mu.Lock()
		now, asked = now+1, asked+1
		most = max(most, now)
		mu.Unlock()
		time.Sleep(50 * time.Millisecond)
		mu.Lock()
		now--
		mu.Unlock()
		if q.Header.Get("Authorization") != "Bearer k2" {
			t.Error("not the kind's key")
		}
		w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"from-other"}}]}`))
	}))
	defer other.Close()
	r.eng.Cfg.AtOnce = 2
	r.eng.Cfg.Agents = []tools.Agent{{Name: "general", Model: "big/x"}, {Name: "lost", Model: "gone/y"}, {Name: "same"}}
	r.eng.Cfg.Models = map[string]HelperModel{"big/x": {Client: &model.Client{URL: other.URL, Key: "k2"}, Ctx: 50000}, "gone/y": {Err: "no provider"}}
	r.say(t, func(ctx context.Context, chat string) string {
		switch {
		case strings.Contains(chat, "MAIN") && !strings.Contains(chat, "from-other"):
			return delegateCalls(`{"task":"a"}`, `{"task":"b"}`, `{"task":"c"}`, `{"task":"d"}`, `{"task":"e","agent":"lost"}`, `{"task":"f","agent":"same"}`)
		case strings.Contains(chat, "MAIN") && strings.Contains(chat, "gone/y can't be used: no provider") && strings.Contains(chat, "from-main"):
			return answer("done")
		}
		return answer("from-main")
	})
	if ans, err := r.turn(context.Background()); ans != "done" || err != nil || asked != 4 || most != 2 {
		t.Fatalf("%q, %v, asked %d, %d at once", ans, err, asked, most)
	}
	if s := string(r.eng.Schema()); strings.Contains(s, "general:") || !strings.Contains(s, `"lost"`) {
		t.Fatalf("schema: %s", s)
	}
}

// A helper whose model fails for good goes on with the fallbacks and says so through the engine, with the main
// agent's model as with its own. What the main agent's models do on screen is not a helper's to call, on none of
// them: they show its reply as it is written, and tell of a takeover.
func TestAHelpersModelFallsOver(t *testing.T) {
	r := newRig(t)
	refuse := func(w http.ResponseWriter) { http.Error(w, "bad key \x1b[2J", http.StatusUnauthorized) }
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if b, _ := io.ReadAll(q.Body); !strings.Contains(string(b), "MAIN") { // a helper with the main agent's model
			refuse(w)
			return
		}
		fmt.Fprintf(w, `{"choices":[{"message":%s,"finish_reason":"stop"}]}`, delegateCalls(`{"task":"a"}`, `{"task":"b","agent":"own"}`))
	}))
	defer first.Close()
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { refuse(w) }))
	defer dead.Close()
	last := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) { // as it is written, as all here ask
		b, _ := io.ReadAll(q.Body)
		who := map[bool]string{true: "for-main", false: "for-helper"}[strings.Contains(string(b), "MAIN")]
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintf(w, "data: {\"choices\":[{\"delta\":{\"content\":%q}}]}\n\ndata: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n", who)
	}))
	defer last.Close()
	var mu sync.Mutex
	shown, mains := "", 0
	show := func(_ bool, text string) { mu.Lock(); shown += text; mu.Unlock() }
	fell := func(string) { mu.Lock(); mains++; mu.Unlock() }
	spare := &model.Client{URL: last.URL, Name: "last/l", Stream: show}
	mid := &model.Client{URL: dead.URL, Model: "m", Name: "mid/m", Stream: show, Next: spare, Fell: fell}
	r.eng.Model.URL, r.eng.Model.Name, r.eng.Model.Next, r.eng.Model.Fell = first.URL, "first/a", mid, fell
	r.eng.Cfg.Delegate, r.eng.Cfg.NoFlagCheck = true, true
	r.eng.Cfg.Agents = []tools.Agent{{Name: "own", Model: "big/x"}}
	r.eng.Cfg.Models = map[string]HelperModel{"big/x": {Client: &model.Client{URL: dead.URL, Model: "x", Name: "big/x", Next: mid}}}
	// the helpers found the first two refused, so the main agent's next request goes to the last without a word
	if ans, err := r.turn(context.Background()); ans != "for-main" || err != nil || mains != 0 || shown != "for-main" {
		t.Fatalf("%q, %v, the main agent's notice ran %d times, and its screen got %q", ans, err, mains, shown)
	}
	log := r.log.String()
	for _, want := range []string{"agent 1: first/a failed", "agent 2: big/x failed", "mid/m failed", "going on with last/l"} {
		if !strings.Contains(log, want) {
			t.Errorf("no %q in the log: %q", want, log)
		}
	}
	if strings.Contains(log, "\x1b[2J") {
		t.Fatalf("log: %q", log)
	}
}

// A helper is told when its limits are near, still reports after its call cap, and one that never reports leaves
// what the log holds.
func TestHelperHandsOverItsWork(t *testing.T) {
	for _, mute := range []bool{false, true} {
		r := newRig(t)
		warned, after := false, false
		r.say(t, func(ctx context.Context, chat string) string {
			switch {
			case strings.Contains(chat, "MAIN") && strings.Contains(chat, "echo lead-"):
				return answer("got the log")
			case strings.Contains(chat, "MAIN") && strings.Contains(chat, "what I have"):
				return answer("got the report")
			case strings.Contains(chat, "MAIN"):
				return delegateCalls(`{"task":"dig"}`)
			case strings.Contains(chat, "out of steps or tool calls"):
				after = true
				if !mute {
					return answer("what I have")
				}
			}
			warned = warned || strings.Contains(chat, "near your limits")
			n := time.Now().UnixNano()
			return multiCall(fmt.Sprintf("echo lead-%d", n), fmt.Sprintf("echo b-%d", n), fmt.Sprintf("echo c-%d", n), fmt.Sprintf("echo d-%d", n))
		})
		want, status := "got the report", "done"
		if mute {
			want, status = "got the log", "failed"
		}
		ans, err := r.turn(context.Background())
		if h := r.eng.Helpers()[0]; ans != want || err != nil || !warned || !after || h.Status != status || len(r.state.Execs) > helperCalls {
			t.Fatalf("mute %v: %q, %v, warned %v, asked %v, %d calls ran, %+v", mute, ans, err, warned, after, len(r.state.Execs), h.Report)
		}
	}
}

func TestAnInvestigationIsRemindedOnce(t *testing.T) {
	t.Run("recon", func(t *testing.T) { reconEnds(t, "recon acme.test", 2) })
	t.Run("a question", func(t *testing.T) { reconEnds(t, "find the subdomains of acme.test", 1) })
}

func reconEnds(t *testing.T, task string, times int) {
	r := newRig(t)
	r.eng.Tools.Extra = &tools.Extra{ReconDir: t.TempDir(), ReconBase: "http://127.0.0.1:1"} // every source is down
	r.eng.Tools.Offer(context.Background(), task)
	r.eng.Cfg.MaxSteps = 40
	ended := 0
	r.say(t, func(_ context.Context, chat string) string {
		for i, s := range []string{"asn", "certs", "tenant", "ranges"} { // the last is refused
			if !strings.Contains(chat, "call-"+s) {
				b, _ := json.Marshal(map[string]any{"role": "assistant", "content": "call-" + s, "tool_calls": []any{map[string]any{"id": fmt.Sprint("r", i), "type": "function",
					"function": map[string]any{"name": "recon_lookup", "arguments": `{"source":"` + s + `","about":"acme.test"}`}}}})
				return string(b)
			}
		}
		if ended++; strings.Contains(chat, "still open") != (ended > 1) {
			t.Error("reminder at the wrong time:", ended)
		}
		return answer("report")
	})
	if ans, err := r.turn(context.Background()); ans != "report" || err != nil || ended != times {
		t.Fatalf("%q %v, ended %d times", ans, err, ended)
	}
	if s := r.eng.Coverage(0); !strings.Contains(s, "Recon, from osm's map") {
		t.Error(s)
	}
}

// An investigation that uses up its calls still ends with a report, and that reply can't call anything.
func TestAnInvestigationReportsAtTheCap(t *testing.T) {
	r := newRig(t)
	r.eng.Tools.Extra = &tools.Extra{ReconDir: t.TempDir(), ReconBase: "http://127.0.0.1:1"}
	r.eng.Tools.Offer(context.Background(), "recon acme.test")
	r.eng.State.Task, r.eng.Cfg.MaxSteps, r.eng.Sup.MaxCalls = "MAIN", 40, 5
	n := 0
	r.say(t, func(_ context.Context, chat string) string {
		if strings.Contains(chat, "no more tools") {
			return answer("report")
		}
		n++
		b, _ := json.Marshal(map[string]any{"role": "assistant", "content": "", "tool_calls": []any{map[string]any{"id": fmt.Sprint("r", n), "type": "function",
			"function": map[string]any{"name": "recon_lookup", "arguments": fmt.Sprintf(`{"source":"asn","about":"acme %d"}`, n)}}}})
		return string(b)
	})
	if ans, err := r.turn(context.Background()); ans != "report" || err != nil || n != 5 {
		t.Fatalf("%q %v after %d calls", ans, err, n)
	}
	n, r.eng.Cfg.MaxSteps = 100, 5 // both limits at once
	r.eng.Sup.NewJob()
	if ans, _ := r.turn(context.Background()); ans != "report" {
		t.Fatalf("%q", ans)
	}
}

// Neither the same call over and over nor an empty reply may cost the user the report.
func TestAnInvestigationAlwaysReports(t *testing.T) {
	for _, empty := range []bool{false, true} {
		r := newRig(t)
		r.eng.Tools.Extra = &tools.Extra{ReconDir: t.TempDir(), ReconBase: "http://127.0.0.1:1"}
		r.eng.Tools.Offer(context.Background(), "recon acme.test")
		r.eng.Cfg.MaxSteps = 40
		n := 0
		r.say(t, func(_ context.Context, chat string) string {
			if strings.Contains(chat, "no more tools") {
				return answer("report")
			}
			if n++; empty && n > 3 {
				return answer("")
			}
			about := "acme"
			if empty {
				about = fmt.Sprint("acme ", n)
			}
			b, _ := json.Marshal(map[string]any{"role": "assistant", "content": "", "tool_calls": []any{map[string]any{"id": fmt.Sprint("r", n), "type": "function",
				"function": map[string]any{"name": "recon_lookup", "arguments": `{"source":"asn","about":"` + about + `"}`}}}})
			return string(b)
		})
		if ans, err := r.turn(context.Background()); ans != "report" || err != nil {
			t.Errorf("empty %v: %q %v after %d replies", empty, ans, err, n)
		}
	}
}

// A reply cut in the middle of a call: the server answers 500 to a conversation that holds the half call.
func TestACutCallDoesNotEndTheRun(t *testing.T) {
	r := newRig(t)
	n := 0
	r.say(t, func(_ context.Context, chat string) string {
		if strings.Contains(chat, "HALF") {
			t.Error("the half call was sent back")
		}
		if n++; n > 1 {
			if !strings.Contains(chat, "was cut off") {
				t.Error("the model doesn't hear why")
			}
			return answer("done")
		}
		b, _ := json.Marshal(map[string]any{"role": "assistant", "content": "", "tool_calls": []any{map[string]any{"id": "a", "type": "function",
			"function": map[string]any{"name": "read", "arguments": `{"path":"HALF`}}}})
		return string(b)
	})
	if ans, err := r.turn(context.Background()); ans != "done" || err != nil {
		t.Fatal(ans, err)
	}
}
