package audit

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func lines(t *testing.T, p string) []map[string]any {
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []map[string]any
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatalf("not a JSON line: %q", sc.Text())
		}
		out = append(out, m)
	}
	return out
}

func TestAppendsAcrossOpens(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "audit.jsonl")
	l, err := Open(p, filepath.Join(dir, "KILL"))
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Write("exec", map[string]any{"id": "e1", "input": "ls", "sha256": "ab"}); err != nil {
		t.Fatal(err)
	}
	l.Write("block", map[string]any{"input": "curl evil.com", "reason": "out of scope"})
	l.Close()
	l, _ = Open(p, filepath.Join(dir, "KILL"))
	l.Write("end", map[string]any{"status": "solved"})
	l.Close()
	ls := lines(t, p)
	if len(ls) != 3 || ls[0]["kind"] != "exec" || ls[0]["id"] != "e1" || ls[2]["status"] != "solved" || ls[0]["time"] == nil {
		t.Fatalf("got %v", ls)
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
		t.Fatalf("audit log mode %v, want 0600", st.Mode().Perm())
	}
}

func TestKillSwitch(t *testing.T) {
	dir := t.TempDir()
	kill := filepath.Join(dir, "KILL")
	l, _ := Open(filepath.Join(dir, "a.jsonl"), kill)
	defer l.Close()
	if l.Killed() {
		t.Fatal("killed without a kill file")
	}
	os.WriteFile(kill, nil, 0o600)
	if !l.Killed() {
		t.Fatal("kill file present but not killed")
	}
}
