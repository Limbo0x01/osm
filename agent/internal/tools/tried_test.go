package tools

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTriedMemory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tried-xss.jsonl")
	a := attemptOf("https://acme.test/search?q=<img src=x onerror={{osm}}>&page=2", "", "")
	if a.Host != "acme.test" || a.Path != "/search" || a.Spot != "q" || a.Shape != "img" {
		t.Fatalf("attemptOf = %+v", a)
	}
	a.Verdict = "NOT PROVEN"
	recordAttempt(path, a)
	recordAttempt(path, a) // identical: deduped
	if got := readAttempts(path); len(got) != 1 {
		t.Fatalf("dedupe: %d attempts", len(got))
	}
	// Same spot and shape, other parameters differ: still the same test.
	same := attemptOf("https://acme.test/search?page=9&q=<img src=y onerror={{osm}}>", "", "")
	if same.key() != a.key() {
		t.Fatal("identical spot+shape must match")
	}
	// Different parameter or shape: a different test, allowed.
	for _, u := range []string{
		"https://acme.test/search?s=<img src=x onerror={{osm}}>",
		"https://acme.test/search?q=<svg onload={{osm}}>",
		"https://acme.test/other?q=<img src=x onerror={{osm}}>",
	} {
		if attemptOf(u, "", "").key() == a.key() {
			t.Fatalf("%s must differ", u)
		}
	}
	// Stored: the inject field is the spot.
	st := attemptOf("https://acme.test/profile", "https://acme.test/comment", `{"text":"<script>{{osm}}</script>"}`)
	if st.Spot != "text" || st.Shape != "script" || st.Path != "/comment" {
		t.Fatalf("stored attemptOf = %+v", st)
	}
	// No secrets or other values are stored.
	b, _ := os.ReadFile(path)
	if strings.Contains(string(b), "page=2") || strings.Contains(string(b), "onerror") {
		t.Fatalf("stored too much: %s", b)
	}
	// Summary is bounded.
	for i := 0; i < 30; i++ {
		x := a
		x.Spot = "p" + strings.Repeat("x", i%3) + string(rune('a'+i%26))
		x.Path = "/p"
		recordAttempt(path, x)
	}
	if s := triedSummary(path, 5); strings.Count(s, "\n- ") != 5 || !strings.Contains(s, "Already tried") {
		t.Fatalf("summary not bounded: %q", s)
	}
	if triedSummary(filepath.Join(t.TempDir(), "none.jsonl"), 5) != "" {
		t.Fatal("empty summary must be empty")
	}
}
