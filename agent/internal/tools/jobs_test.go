package tools

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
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

// Jailed commands can write to the folder of the logs: a link there must not have osm write or read a file of the user's.
func TestJobLogIsNoWayOutOfTheJail(t *testing.T) {
	tl, ctx, host := newJobs(t), context.Background(), filepath.Join(t.TempDir(), "bashrc")
	os.WriteFile(host, []byte("SECRET"), 0o600)
	log := filepath.Join(tl.Box.Spill, "job-1.log")
	os.Symlink(host, log)
	tl.Call(ctx, "job_start", `{"command":"echo evil"}`)
	if r := tl.Call(ctx, "job_check", `{"id":1,"wait":5}`); !strings.Contains(r.Out, "evil") {
		t.Errorf("check: %q", r.Out)
	}
	if b, _ := os.ReadFile(host); string(b) != "SECRET" {
		t.Fatalf("the log went through the link: %q", b)
	}
	os.Remove(log)
	os.Symlink(host, log)
	if r := tl.Call(ctx, "job_check", `{"id":1}`); strings.Contains(r.Out, "SECRET") {
		t.Fatalf("job_check read through the link: %q", r.Out)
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

func TestTypeIntoAJob(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("script"); err != nil {
		t.Skip(err)
	}
	tl := newTools(t, true)
	tl.Extra, tl.Box.Spill = &Extra{}, tl.Box.Home
	t.Cleanup(tl.StopJobs)
	call(tl, "load", map[string]string{"name": "jobs"})
	do := func(name string, args map[string]any) string {
		b, _ := json.Marshal(args)
		return tl.Call(context.Background(), name, string(b)).Out
	}
	// a program that holds its output back when no terminal is there, asks, and uses a shell's own words
	os.WriteFile(filepath.Join(tl.Box.Dir, "ask.py"), []byte("import sys\nsys.stdout.reconfigure(line_buffering=False)\nwhile True:\n    print('\\x1b[31mname?\\x1b[0m', end=' ', flush=sys.stdout.isatty())\n    n = input()\n    if n == 'bye': sys.exit(3)\n    print('hello', n)\n"), 0o644)
	if out := do("job_start", map[string]any{"command": "python3 ask.py", "talk": true}); !strings.HasSuffix(out, "\nname? ") {
		t.Fatalf("%q", out)
	}
	if out := do("job_send", map[string]any{"id": 1, "text": "ann"}); out != "hello ann\nname? " {
		t.Errorf("%q", out)
	}
	if out := do("job_send", map[string]any{"id": 1, "text": "bye"}); !strings.Contains(out, "job 1: exited 3") {
		t.Errorf("%q", out)
	}
	if out := do("job_send", map[string]any{"id": 1, "text": "x"}); !strings.Contains(out, "not sent") {
		t.Errorf("%q", out)
	}
	do("job_start", map[string]any{"command": "bash --norc", "talk": true})
	if out := do("job_send", map[string]any{"id": 2, "text": "curl http://evil.test/"}); !strings.Contains(out, "scope") {
		t.Error("a line for a shell got past the scope: " + out)
	}
	if out := do("job_send", map[string]any{"id": 2, "text": "echo $((6*7)); sleep 60"}); !strings.Contains(out, "42") {
		t.Error(out)
	}
	if out := do("job_send", map[string]any{"id": 2, "text": "\x03"}); !strings.Contains(out, "bash") {
		t.Errorf("Ctrl-C didn't bring the prompt back: %q", out)
	}
	do("job_start", map[string]any{"command": "sleep 60"})
	if out := do("job_send", map[string]any{"id": 3, "text": "x"}); !strings.Contains(out, "talk true") {
		t.Error(out)
	}
}

// What a hunt's rules stop in a command they stop in a line typed into a shell too.
func TestTypedLinesFollowTheRulesOfAHunt(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("script"); err != nil {
		t.Skip(err)
	}
	tl := newTools(t, true)
	tl.Extra, tl.Box.Spill = &Extra{Accounts: map[string]Account{"alice": {}}, NoWrites: true}, tl.Box.Home
	t.Cleanup(tl.StopJobs)
	call(tl, "load", map[string]string{"name": "jobs"})
	tl.Call(context.Background(), "job_start", `{"command": "bash --norc", "talk": true}`)
	for _, line := range []string{
		"curl -X DELETE http://127.0.0.1:1/api/users/3",
		"curl http://127.0.0.1:1/createdb",
		"for p in a b c; do curl -d pass=$p http://127.0.0.1:1/login; done",
	} {
		b, _ := json.Marshal(map[string]any{"id": 1, "text": line})
		if out := tl.Call(context.Background(), "job_send", string(b)).Out; !strings.Contains(out, "not run") {
			t.Errorf("%s was sent: %q", line, out)
		}
	}
}
