package tools

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"osm/internal/audit"
	"osm/internal/evidence"
)

func newJobs(t *testing.T) *Tools {
	tl := newTools(t, false)
	tl.Box.Spill, tl.Box.Timeout, tl.Extra = t.TempDir(), time.Second, &Extra{}
	tl.Call(context.Background(), "load", `{"name":"jobs"}`)
	t.Cleanup(tl.StopJobs)
	return tl
}

func TestJobRunsPastTheCommandTimeout(t *testing.T) {
	tl, ctx := newJobs(t), context.Background()
	if r := tl.Call(ctx, "job_start", `{"command":"sleep 2; echo done"}`); !strings.HasPrefix(r.Out, "job 1 started; log: ") || r.Ran {
		t.Fatalf("start: %+v", r)
	}
	if r := tl.Call(ctx, "job_check", `{"id":1,"wait":5}`); !strings.Contains(r.Out, "exited 0") || !strings.Contains(r.Out, "done") || !r.Ran {
		t.Fatalf("check: %+v", r)
	}
}

func TestJobStopKillsIt(t *testing.T) {
	tl, ctx := newJobs(t), context.Background()
	tl.Call(ctx, "job_start", `{"command":"sleep 60"}`)
	if r := tl.Call(ctx, "job_stop", `{"id":1}`); r.Out != "job 1 stopped" {
		t.Fatalf("stop: %q", r.Out)
	}
	for end := time.Now().Add(2 * time.Second); tl.Jobs()[0].Running; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("still running 2 s after job_stop")
		}
	}
	if r := tl.Call(ctx, "job_stop", `{"id":7}`); r.Out != "no job 7" {
		t.Fatalf("bad id: %q", r.Out)
	}
}

func TestJobsAreScopeChecked(t *testing.T) {
	tl := newJobs(t)
	if r := tl.Call(context.Background(), "job_start", `{"command":"curl http://8.8.8.8/"}`); r.Blocked == "" || len(tl.Jobs()) != 0 {
		t.Fatalf("out-of-scope job: %+v, %d jobs", r, len(tl.Jobs()))
	}
}

func TestJobCheckOutputIsEvidence(t *testing.T) {
	tl, ctx := newJobs(t), context.Background()
	start := tl.Call(ctx, "job_start", `{"command":"base64 -d <<< T1NNe2JnX2ZvdW5kfQ=="}`)
	check := tl.Call(ctx, "job_check", `{"id":1,"wait":10}`)
	if !check.Ran || !strings.Contains(check.Out, "OSM{bg_found}") {
		t.Fatalf("check: %+v", check)
	}
	obs := []evidence.Obs{{ID: "e1", Input: start.Input}, {ID: "e2", Input: check.Input, Out: check.Out}}
	if v := evidence.Check("OSM{bg_found}", obs, evidence.SeenIn); !v.OK {
		t.Fatalf("a flag a background job printed must pass the gate: %+v", v)
	}
}

func TestKillSwitchEndsAJob(t *testing.T) {
	tl := newTools(t, false)
	tl.Extra, tl.Box.Spill = &Extra{}, t.TempDir()
	kill := filepath.Join(t.TempDir(), "KILL")
	al, err := audit.Open(filepath.Join(t.TempDir(), "audit.jsonl"), kill)
	if err != nil {
		t.Fatal(err)
	}
	defer al.Close()
	tl.Watch = al.Watch
	tl.Call(context.Background(), "load", `{"name":"jobs"}`)
	tl.Call(context.Background(), "job_start", `{"command":"sleep 60"}`)
	if j := tl.Jobs(); len(j) != 1 || !j[0].Running {
		t.Fatalf("not started: %+v", j)
	}
	os.WriteFile(kill, nil, 0o600)
	for end := time.Now().Add(5 * time.Second); tl.Jobs()[0].Running; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the job outlived the kill switch")
		}
	}
}
