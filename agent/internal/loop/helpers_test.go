package loop

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"osm/internal/model"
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
