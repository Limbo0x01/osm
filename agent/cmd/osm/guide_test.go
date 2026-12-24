package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGuideKnowsEveryCommand(t *testing.T) {
	g := guide("/home/x", "10.0.0.0/8", "local/m1")
	for _, c := range commands {
		if !strings.Contains(g, c.Label+" ") {
			t.Error("missing", c.Label)
		}
	}
	if strings.Contains(g, "%") || !strings.Contains(g, "/home/x") || !strings.Contains(g, "10.0.0.0/8") || len(g) > 9000 {
		t.Errorf("%d chars: %s", len(g), g)
	}
}

func TestPortTalk(t *testing.T) {
	for s, want := range map[string]bool{"what is running on port 8001": true, "scan localhost": true, "which services are listening?": true, "write a report": false, "export the notes": false, "is this important?": false} {
		if portTalk.MatchString(s) != want {
			t.Error(s)
		}
	}
}

// What a command changes reaches the model with the next message, each thing once.
func TestTheModelHearsOfAChangedScope(t *testing.T) {
	r := newChat(t, "")
	r.start()
	r.typeKeys("/scope 10.0.0.1, a.test  b.test\r", "/scope 10.0.0.1,a.test,b.test\r")
	r.waitFor(t, "scope: 10.0.0.1,a.test,b.test")
	r.typeKeys("hi\r")
	r.waitFor(t, "done in")
	r.waitFor(t, "1 step")
	r.exit(t)
	r.fake.mu.Lock()
	defer r.fake.mu.Unlock()
	ms := r.fake.bodies[0]["messages"].([]any)
	if last := ms[len(ms)-1].(map[string]any)["content"].(string); strings.Count(last, "set osm's scope to 10.0.0.1,a.test,b.test") != 1 {
		t.Errorf("sent %q", last)
	}
}

func TestReportTalk(t *testing.T) {
	for s, want := range map[string]bool{"make a bug report of what you found": true, "write the vulnerability report": true, "report the findings": true, "find bugs and report back": false, "read report.md": false, "open the sales report": false} {
		if reportTalk.MatchString(s) != want {
			t.Error(s)
		}
	}
}

func TestHuntTalk(t *testing.T) {
	for s, want := range map[string]bool{"hunt for access bugs on http://x with alice and bob": true, "test it for idor": true, "what is idor": false, "write a poem": false} {
		if (huntTalk.MatchString(s) && accessTalk.MatchString(s)) != want {
			t.Error(s)
		}
	}
}

// "run httpx on hosts.txt" names its targets in the file.
func TestAListOfTargetsNamesThem(t *testing.T) {
	dir := t.TempDir()
	for n, text := range map[string]string{"hosts.txt": "http://127.0.0.1:8000\nb.test\n", "app.py": "URL = 'http://127.0.0.1:8000'\n"} {
		os.WriteFile(filepath.Join(dir, n), []byte(text), 0o644)
	}
	os.WriteFile(filepath.Join(filepath.Dir(dir), "out.txt"), []byte("127.0.0.1\n"), 0o644)
	c := &chat{o: chatOpts{Home: t.TempDir(), Cwd: dir}}
	for msg, want := range map[string]bool{"run httpx on `hosts.txt`.": true, "explain app.py": false, "read ../out.txt": false, "read gone.txt": false} {
		if got := strings.Contains(c.targetLists(msg), "127.0.0.1"); got != want {
			t.Error(msg, got)
		}
	}
}
