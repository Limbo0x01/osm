package supervisor

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func sh(c string) string { return `{"command":` + quote(c) + `}` }
func quote(s string) string {
	return `"` + strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), `"`, `\"`) + `"`
}

func newSup(t *testing.T) *Supervisor {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "note.txt"), nil, 0o644)
	return &Supervisor{Dir: dir, MaxCalls: 100, MaxTokens: 1 << 30}
}

func TestIdenticalCallsNudgeThenStop(t *testing.T) {
	s := newSup(t)
	s.After("run_shell", sh("cat note.txt"), "x")
	if s.Repeating() {
		t.Fatal("repeating after one call")
	}
	out, _ := s.After("run_shell", sh("cat note.txt"), "x")
	if !strings.HasPrefix(out, "(identical to your previous call") || s.Repeating() {
		t.Fatalf("no nudge, or ended too early: %q", out)
	}
	s.After("run_shell", sh("cat note.txt"), "x")
	if !s.Repeating() || s.Stop() != "" {
		t.Fatalf("3 identical calls end the attempt (Repeating), not the task (Stop=%q)", s.Stop())
	}
}

// The same call with a new answer (a live history, a server that came up) isn't "the same result".
func TestRepeatWithANewAnswerIsNoRepeat(t *testing.T) {
	s := newSup(t)
	s.After("caido_search", `{}`, "1 request")
	if out, _ := s.After("caido_search", `{}`, "2 requests"); out != "2 requests" {
		t.Error(out)
	}
	if s.Before("run_shell", sh("find / -name x")) == "" || s.Before("run_shell", sh("find / -maxdepth 2 -name x")) != "" {
		t.Error("find / with and without a depth")
	}
}

func TestFetchKey(t *testing.T) {
	for _, tc := range []struct{ name, args, want string }{
		{"http_request", `{"method":"GET","url":"http://127.0.0.1:8101/"}`, "fetch GET http://127.0.0.1:8101/"},
		{"http_request", `{"url":"http://127.0.0.1:8101/x"}`, "fetch GET http://127.0.0.1:8101/x"}, // method defaults
		{"http_request", `{"method":"post","url":"http://127.0.0.1:8101/login"}`, "fetch POST http://127.0.0.1:8101/login"},
		{"run_shell", sh("curl -s -i http://127.0.0.1:8101/"), "fetch GET http://127.0.0.1:8101/"},
		{"run_shell", sh("curl -s -X POST -d 'a=1' http://127.0.0.1:8101/login"), "fetch POST http://127.0.0.1:8101/login curl -s -X POST -d 'a=1' http://127.0.0.1:8101/login"},
		{"run_shell", sh("curl -sXPOST 127.0.0.1:8101/x"), "fetch POST 127.0.0.1:8101/x"},
		{"run_shell", sh("curl -s -o page.html http://127.0.0.1:8101/ | head"), "fetch GET http://127.0.0.1:8101/"},
		{"read", `{"path":"note.txt"}`, "read note.txt"},
	} {
		k, ok := fetchKey(tc.name, tc.args)
		if !ok || k != tc.want {
			t.Errorf("fetchKey(%s) = %q,%v; want %q", tc.name, k, ok, tc.want)
		}
	}
	if _, ok := fetchKey("run_shell", sh("curl -s http://a/ | curl -s http://b/")); ok {
		t.Error("two curl stages: want no fetch key")
	}
	if _, ok := fetchKey("run_shell", sh("ls -la")); ok {
		t.Error("ls: want no fetch key")
	}
}

func TestSameTargetSameResultNudge(t *testing.T) {
	s := newSup(t)
	s.After("http_request", `{"method":"GET","url":"http://127.0.0.1:8101/"}`, "HTTP/1.0 200 OK")
	out, _ := s.After("run_shell", sh("curl -s -i http://127.0.0.1:8101/"), "HTTP/1.0 200 OK") // same target, other tool
	if !strings.HasPrefix(out, "(same target, same result") {
		t.Fatalf("want same-target nudge, got %q", out)
	}
	out, _ = s.After("run_shell", sh("curl -s -i http://127.0.0.1:8101/"), "HTTP/1.0 200 OK\nchanged body") // new output: no nudge
	if strings.HasPrefix(out, "(same target") {
		t.Fatalf("changed output must not nudge: %q", out)
	}
}

func TestLessonsDiscoveryNudgeOncePerJob(t *testing.T) {
	s := newSup(t)
	s.Lessons = []string{"disallow-robot: robots.txt leak", "idor-numeric: ids, no check"}
	out, _ := s.After("run_shell", sh("curl -s http://127.0.0.1:8101/"), "200 OK")
	if !strings.Contains(out, `(learned lessons: disallow-robot: robots.txt leak · idor-numeric: ids, no check`) {
		t.Fatalf("first call nudge: %q", out)
	}
	out, _ = s.After("run_shell", sh("curl -s http://127.0.0.1:8101/x"), "200 OK")
	if strings.Contains(out, "learned lessons") {
		t.Fatalf("nudge fired twice: %q", out)
	}
	s.NewJob()
	out, _ = s.After("read", `{"path":"note.txt"}`, "data") // file-kind first calls nudge too
	if !strings.Contains(out, "learned lessons") {
		t.Fatalf("read nudge: %q", out)
	}
	out, _ = s.After("load", `{"name":"x"}`, "loaded") // the load itself never nudges
	if strings.Contains(out, "learned lessons") {
		t.Fatalf("load must not nudge: %q", out)
	}
	s.NewJob()
	out, _ = s.After("http_request", `{"method":"GET","url":"http://127.0.0.1:8101/"}`, "200 OK")
	if !strings.Contains(out, "learned lessons") {
		t.Fatalf("new job nudge: %q", out)
	}
}

func TestLessonsNudgeCapsAtTwelve(t *testing.T) {
	s := newSup(t)
	for i := 0; i < 15; i++ {
		s.Lessons = append(s.Lessons, fmt.Sprintf("k%02d: desc", i))
	}
	out, _ := s.After("run_shell", sh("ls"), "ok")
	if !strings.Contains(out, "+ 3 more") || strings.Contains(out, "k14") {
		t.Fatalf("capped nudge: %q", out)
	}
}

func TestSameOutputThreeTimesNudges(t *testing.T) {
	s := newSup(t)
	s.After("run_shell", sh("a1"), "same")
	s.After("run_shell", sh("a2"), "same")
	out, stuck := s.After("run_shell", sh("a3"), "same")
	if !stuck || !strings.HasPrefix(out, "(the last 3 commands all gave this same output") || strings.Contains(out, "knowledge-base") {
		t.Fatalf("got stuck=%v %q", stuck, out)
	}
}

func TestClosingNotesIsNotBeingStuck(t *testing.T) {
	s := newSup(t)
	for i := range 4 {
		if out, stuck := s.After("recon_note", fmt.Sprintf(`{"id":%d}`, i), "closed"); stuck || out != "closed" {
			t.Fatalf("note %d: stuck=%v %q", i, stuck, out)
		}
	}
}

func TestNearDuplicateShellIsBlocked(t *testing.T) {
	s := newSup(t)
	s.BlockRepeats = true
	if m := s.Before("run_shell", sh("strings firmware.bin")); m != "" {
		t.Fatalf("first call blocked: %q", m)
	}
	if m := s.Before("run_shell", sh("strings firmware.bin 2>/dev/null | head -5")); !strings.HasPrefix(m, "(not run: nearly the same") {
		t.Fatalf("cosmetic repeat not blocked: %q", m)
	}
	if m := s.Before("run_shell", sh("ls -la")); m != "" || s.Before("run_shell", sh("ls -la")) != "" {
		t.Fatal("short commands (rerun after unzip) must not be blocked")
	}
	h := `{"method":"GET","url":"http://127.0.0.1:8000/?dev=1","body":""}`
	if s.Before("http_request", h) != "" || s.Before("http_request", h) != "" {
		t.Fatal("web requests must not be blocked as near-duplicates")
	}
	s.Before("run_shell", sh("strings firmware.bin | tail -3"))
	s.Before("run_shell", sh("strings firmware.bin ; echo"))
	if m := s.Before("run_shell", sh("strings  firmware.bin")); m != "" {
		t.Fatalf("at most 3 blocks per attempt, got a 4th: %q", m)
	}
	if s.Blocked != 3 {
		t.Fatalf("Blocked=%d", s.Blocked)
	}
}

func TestWholeDiskFindAndForegroundServer(t *testing.T) {
	s := newSup(t)
	if m := s.Before("run_shell", sh("find / -name 'flag*'")); !strings.Contains(m, "find / searches the whole disk") || !strings.Contains(m, "note.txt") {
		t.Fatalf("find /: %q", m)
	}
	if m := s.Before("run_shell", sh("find . -name 'flag*'")); m != "" {
		t.Fatalf("find . blocked: %q", m)
	}
	if m := s.Before("run_shell", sh("python3 -m http.server 8000")); !strings.Contains(m, "starts a server") {
		t.Fatalf("foreground server: %q", m)
	}
	for _, c := range []string{"python3 -m http.server 8000 > s.log 2>&1 & sleep 2; curl -s 127.0.0.1:8000/", "timeout 5 nc -lvp 4444"} {
		if m := s.Before("run_shell", sh(c)); m != "" {
			t.Fatalf("%q blocked: %q", c, m)
		}
	}
}

func TestMissingFileListsTheDir(t *testing.T) {
	s := newSup(t)
	out, _ := s.After("run_shell", sh("cat x.txt"), "cat: x.txt: No such file or directory")
	if !strings.HasSuffix(out, "(files in the working directory "+s.Dir+": note.txt)") {
		t.Fatalf("got %q", out)
	}
}

func TestCaps(t *testing.T) {
	s := newSup(t)
	s.MaxCalls, s.MaxTokens = 2, 100
	s.Before("run_shell", sh("a"))
	if s.Stop() != "" {
		t.Fatal("stopped early")
	}
	s.Before("run_shell", sh("b"))
	if !strings.Contains(s.Stop(), "tool-call cap") {
		t.Fatalf("got %q", s.Stop())
	}
	s = newSup(t)
	s.MaxTokens = 100
	s.Spend(101)
	if !strings.Contains(s.Stop(), "token cap") {
		t.Fatalf("got %q", s.Stop())
	}
}

func TestNewAttemptKeepsCaps(t *testing.T) {
	s := newSup(t)
	s.MaxCalls = 3
	s.After("run_shell", sh("x"), "o")
	s.After("run_shell", sh("x"), "o")
	s.Before("run_shell", sh("x"))
	s.Before("run_shell", sh("y"))
	s.NewAttempt()
	if s.repeats != 0 || s.lastKey != "" || len(s.outs) != 0 {
		t.Fatal("per-attempt state not reset")
	}
	s.Before("run_shell", sh("z"))
	if !strings.Contains(s.Stop(), "tool-call cap") {
		t.Fatal("calls must count across attempts")
	}
}

func TestNewJobResetsCaps(t *testing.T) {
	s := newSup(t)
	s.MaxCalls, s.MaxTokens = 1, 10
	s.Before("run_shell", sh("a"))
	s.Spend(11)
	if s.Stop() == "" {
		t.Fatal("caps not reached")
	}
	s.NewJob()
	if s.Stop() != "" || s.lastKey != "" {
		t.Fatalf("NewJob kept caps or repeat state: %q", s.Stop())
	}
}

func TestLooping(t *testing.T) {
	if !Looping(strings.Repeat(`"`, 2000)) {
		t.Fatal("degenerate repetition not detected")
	}
	normal := "I'll decode the base32 note first, then check whether the result is reversed or XORed. " +
		"The file listing showed note.txt and a binary called firmware.bin; strings on the binary may reveal more. " +
		"If that fails, the sqlite database could hold the flag in a users table, so dump it and grep for OSM. " +
		"Another idea: the PNG may carry a zip appended after IEND, which unzip -l would list without extracting. " +
		"Hex dumps of the header bytes tell gzip (1f8b) from bzip2 (425a68) and xz (fd377a585a00) quickly. " +
		"Finally the web app on port 8000 might leak a debug page when ?debug=1 or an X-Debug header is sent."
	if Looping(normal[:500]) || Looping(normal) {
		t.Fatal("normal text flagged")
	}
}

func TestWaitingForAJobIsNotRepeating(t *testing.T) {
	s := newSup(t)
	for i := 0; i < 6; i++ {
		if out, _ := s.After("job_check", `{"id":1,"wait":120}`, "job 1: running"); out != "job 1: running" || s.Repeating() {
			t.Fatalf("check %d: %q repeating=%v", i, out, s.Repeating())
		}
	}
}

func TestAnotherPayloadIsAnotherTest(t *testing.T) {
	s := newSup(t)
	for _, c := range [][2]string{
		{"http_request", `{"method":"POST","url":"http://127.0.0.1/login","body":"user=a' OR 1=1--"}`},
		{"http_request", `{"method":"POST","url":"http://127.0.0.1/login","body":"user=admin'--"}`},
		{"run_shell", sh("curl -s -d user=1 http://127.0.0.1/login")},
		{"run_shell", sh("curl -s -d user=2 http://127.0.0.1/login")},
		{"run_shell", sh("curl -s -H 'X-User: 3' http://127.0.0.1/login")},
	} {
		if out, _ := s.After(c[0], c[1], "Login failed"); strings.Contains(out, "same target, same result") {
			t.Fatalf("%s told to move on: %q", c[1], out)
		}
	}
}

func TestNotesCostNoCalls(t *testing.T) {
	s := &Supervisor{MaxCalls: 1}
	s.NewJob()
	if s.Before("recon_note", "{}") != "" || s.Before("recon_lookup", "{}") != "" || s.Before("recon_note", "{}") != "" || s.Before("recon_lookup", "{}") == "" {
		t.Error("a note counts, or the cap doesn't")
	}
}

func TestStepsInADebuggerAreNoRepeat(t *testing.T) {
	s := &Supervisor{}
	for _, out := range []string{"5\ti++;", "6\tf(i);", "7\tg();", "8\treturn;"} {
		s.After("job_send", `{"id": 1, "text": "next"}`, out)
		if s.Repeating() {
			t.Fatal("ended at " + out)
		}
	}
	s.After("job_send", `{"id": 1, "text": "next"}`, "The program is not being run.")
	s.After("job_send", `{"id": 1, "text": "next"}`, "The program is not being run.")
	s.After("job_send", `{"id": 1, "text": "next"}`, "The program is not being run.")
	if !s.Repeating() {
		t.Error("the same line with the same answer three times is a repeat")
	}
}

// In quotes it goes to the target as a payload; and who searches this disk for a word list is told where they are.
func TestWholeDiskFindInAPayload(t *testing.T) {
	s := newSup(t)
	s.Lists = func() string { return "/opt/SecLists" }
	for _, c := range []string{
		`curl -s 127.0.0.1:8000/ping --data-urlencode 'ip=x|find / -name "note*" 2>/dev/null'`,
		`r(){ curl -s -G 127.0.0.1:8000/up.php --data-urlencode "c=$1"; }; r "id; find / -name \"note*\" -not -path '/proc/*'"`,
		`python3 x.py 'id; pwd' 'find / -iname "*note*"'`,
	} {
		if m := s.Before("run_shell", sh(c)); m != "" {
			t.Errorf("%s\n%s", c, m)
		}
	}
	for _, c := range []string{`which ffuf; find / -name 'common.txt'`, `ls -S $(find / -name '*plugin*')`, `curl -d 'a=1' 127.0.0.1:8000; find / -name 'x'`} {
		if m := s.Before("run_shell", sh(c)); !strings.Contains(m, "whole disk") || !strings.Contains(m, "/opt/SecLists") {
			t.Errorf("%s\n%q", c, m)
		}
	}
}
