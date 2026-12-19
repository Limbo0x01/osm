package supervisor

import (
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

func TestSameOutputThreeTimesNudges(t *testing.T) {
	s := newSup(t)
	s.After("run_shell", sh("a1"), "same")
	s.After("run_shell", sh("a2"), "same")
	out, stuck := s.After("run_shell", sh("a3"), "same")
	if !stuck || !strings.HasPrefix(out, "(the last 3 commands all gave this same output") || strings.Contains(out, "knowledge-base") {
		t.Fatalf("got stuck=%v %q", stuck, out)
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
