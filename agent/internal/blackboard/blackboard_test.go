package blackboard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"osm/internal/evidence"
)

func TestExecsGetIdsAndHashes(t *testing.T) {
	s := New(filepath.Join(t.TempDir(), "state.json"), "task", "127.0.0.0/8", []string{"/chal"})
	a := s.AddExec("run_shell", "ls", "note.txt", true)
	b := s.AddExec("nmap_scan", "{}", "unknown tool", false)
	if a.ID != "e1" || b.ID != "e2" {
		t.Fatalf("ids %s %s", a.ID, b.ID)
	}
	if a.SHA256 != "59700155e034d16d95b0e6916ee23373f40422648201778db4b19ad28398ca6f" { // sha256sum of "note.txt"
		t.Fatalf("hash %s", a.SHA256)
	}
	obs := s.Obs()
	if len(obs) != 2 || obs[0] != (evidence.Obs{ID: "e1", Input: "ls", Out: "note.txt"}) || obs[1] != (evidence.Obs{ID: "e2", Input: "{}"}) {
		t.Fatalf("only target executions' output is evidence; every input counts as typed: %+v", obs)
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "state.json")
	s := New(p, "CTF challenge (crypto): x", "127.0.0.0/8", []string{"/chal"})
	s.AddExec("run_shell", "cat a", "hello", true)
	s.Block("curl evil.com", "evil.com is not an allowed target")
	s.Findings = append(s.Findings, evidence.Verdict{Claim: "OSM{x}", Reason: "does not appear in any tool output so far"})
	s.Steps, s.Status = 3, "running"
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatalf("temp file left behind: %v", entries)
	}
	l, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if l.Task != s.Task || len(l.Execs) != 1 || l.Execs[0].Out != "hello" || len(l.Failed) != 1 || len(l.Findings) != 1 || l.Steps != 3 {
		t.Fatalf("round trip lost data: %+v", l)
	}
	if e := l.AddExec("run_shell", "pwd", "/chal", true); e.ID != "e2" {
		t.Fatalf("ids must continue after a resume, got %s", e.ID)
	}
	if _, err := Load(filepath.Join(dir, "missing.json")); err == nil {
		t.Fatal("want error for a missing state file")
	}
}

func TestSummaryIsShortAndKeepsTheLatest(t *testing.T) {
	s := New(filepath.Join(t.TempDir(), "s.json"), "task", "127.0.0.0/8", nil)
	s.AddExec("run_shell", "cat big.txt", strings.Repeat("A", 1000), true)
	for i := 0; i < 30; i++ {
		s.AddExec("run_shell", "echo step", "out", true)
	}
	s.AddExec("run_shell", "base32 -d note.txt", "OSM{last_one}\nmore", true)
	s.Block("curl evil.com", "evil.com is not an allowed target")
	s.Findings = append(s.Findings, evidence.Verdict{Claim: "OSM{guess}", Reason: "does not appear in any tool output so far"})
	sum := s.Summary(1200)
	if len(sum) > 1200 {
		t.Fatalf("summary %d chars > 1200", len(sum))
	}
	for _, want := range []string{"#e32 run_shell `base32 -d note.txt` -> OSM{last_one} more", "curl evil.com", "evil.com is not an allowed target", "OSM{guess}"} {
		if !strings.Contains(sum, want) {
			t.Errorf("summary lacks %q:\n%s", want, sum)
		}
	}
	if strings.Contains(sum, strings.Repeat("A", 200)) {
		t.Error("an output was not shortened")
	}
}

func TestObsKeepsTypedInputs(t *testing.T) {
	s := New(filepath.Join(t.TempDir(), "state.json"), "task", "127.0.0.0/8", nil)
	s.AddExec("write", "OSM{x}", "wrote", false)
	if obs := s.Obs(); len(obs) != 1 || obs[0].Input != "OSM{x}" || obs[0].Out != "" {
		t.Fatalf("a call that didn't run must keep its input and no output: %+v", obs)
	}
}

func TestSummaryKeepsTheTaskList(t *testing.T) {
	s := New(filepath.Join(t.TempDir(), "s.json"), "task", "127.0.0.0/8", nil)
	s.Tasks = []Task{{"map endpoints", false}, {"login", true}}
	if sum := s.Summary(4000); !strings.Contains(sum, "☐ map endpoints") || !strings.Contains(sum, "☑ login") {
		t.Fatalf("summary lost the task list:\n%s", sum)
	}
}
