package lessons

import (
	"os"
	"path/filepath"
	"testing"

	"osm/internal/blackboard"
)

func loadExec(name string) blackboard.Exec {
	return blackboard.Exec{Tool: "load", Input: `{"name":"` + name + `"}`, Ran: true}
}

func TestRecordUseCountsEachKindOnce(t *testing.T) {
	dir, run := t.TempDir(), t.TempDir()
	st := blackboard.New(filepath.Join(run, "state.json"), "task", "scope", []string{"x"})
	st.Execs = []blackboard.Exec{
		loadExec("robots-txt-disallow-leak"), // same kind twice: one load
		loadExec("robots-txt-disallowed-path-leak"),
		loadExec("idor-numeric-ids"),
		{Tool: "run_shell", Input: `{"command":"ls"}`, Ran: true}, // not a load
		{Tool: "load", Input: `{"name":"playbooks"}`, Ran: true},  // the list, not a lesson
	}
	RecordUse(dir, st, true)
	RecordUse(dir, st, false) // second run: same kinds again, this time unsolved
	m := LoadStats(dir)
	if m["disallow-robot"] == nil || m["disallow-robot"].Loaded != 2 || m["disallow-robot"].Solved != 1 {
		t.Fatalf("disallow-robot: %+v", m["disallow-robot"])
	}
	if m["id-idor-numeric"].Solved != 1 {
		t.Fatalf("idor: %+v", m["id-idor-numeric"])
	}
	if _, err := os.Stat(filepath.Join(dir, ".stats.json")); err != nil {
		t.Fatal("stats file written")
	}
}

func TestStaleAfterThreeMisses(t *testing.T) {
	dir, run := t.TempDir(), t.TempDir()
	for i := 0; i < 3; i++ { // three loads, never solved
		st := blackboard.New(filepath.Join(run, "state.json"), "task", "scope", []string{"x"})
		st.Execs = []blackboard.Exec{loadExec("sqli-error-based")}
		RecordUse(dir, st, false)
	}
	for i := 0; i < 3; i++ { // three loads, two solved
		st := blackboard.New(filepath.Join(run, "state.json"), "task", "scope", []string{"x"})
		st.Execs = []blackboard.Exec{loadExec("robots-txt-disallow-leak")}
		RecordUse(dir, st, i < 2)
	}
	stale := Stale(LoadStats(dir))
	if len(stale) != 1 || stale[0] != "based-error-sqli" {
		t.Fatalf("stale: %v", stale)
	}
}
