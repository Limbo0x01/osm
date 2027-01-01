package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"osm/internal/blackboard"
	"osm/internal/tools"
)

func TestWriteupPromptUsesOnlyEvidence(t *testing.T) {
	st := blackboard.New(filepath.Join(t.TempDir(), "s.json"), "find an IDOR in /api/orders", "127.0.0.0/8", nil)
	st.AddExec("http_request", "curl -s -i -m 20 -X GET http://127.0.0.1/api/orders/2", `HTTP/1.1 200 OK {"email":"b@x"}`, true)
	st.AddExec("write", "secret-typed", "wrote", false)
	p := writeupPrompt(st, false)
	for _, want := range []string{"steps to reproduce", "#e1", "(unverified)", `"email":"b@x"`, "find an IDOR"} {
		if !strings.Contains(p, want) {
			t.Errorf("prompt lacks %q:\n%s", want, p)
		}
	}
	if strings.Contains(p, "secret-typed") {
		t.Fatal("a call that didn't run is not evidence")
	}
	for i := 0; i < 30; i++ {
		st.AddExec("run_shell", fmt.Sprintf("step %d", i), strings.Repeat("o", 1000), true)
	}
	if p := writeupPrompt(st, true); len(p) > 9000 || !strings.Contains(p, "step 29") || !strings.Contains(p, "flag") {
		t.Fatalf("prompt %d chars, newest kept %v", len(p), strings.Contains(p, "step 29"))
	}
}

func TestWriteupIsSaved(t *testing.T) {
	if !tools.JailWorks() {
		t.Skip("bubblewrap not usable here")
	}
	r := newChat(t, "", reply("", "cat cipher.txt"), reply("answer-ok", ""), reply("# Report\nthe steps", ""), reply("# Report\nthe steps", ""))
	r.start()
	r.typeKeys("look at the cipher\r")
	r.waitFor(t, "answer-ok")
	host := filepath.Join(t.TempDir(), "bashrc")
	os.Symlink(host, filepath.Join(r.opts.Cwd, "link.md")) // the agent left it
	r.typeKeys("/writeup link.md\r")
	r.waitFor(t, "escapes")
	if _, err := os.Stat(host); err == nil {
		t.Fatal("the writeup went through a link, out of the work folder")
	}
	r.typeKeys("/writeup r.md\r")
	r.waitFor(t, "saved ")
	time.Sleep(100 * time.Millisecond)
	r.exit(t)
	if _, ok := r.fake.bodies[2]["tools"]; ok {
		t.Fatal("the writeup request must not offer tools")
	}
	if b, _ := os.ReadFile(filepath.Join(r.opts.Cwd, "r.md")); !strings.Contains(string(b), "# Report") {
		t.Fatalf("saved %q", b)
	}
}

// A bug report is written by the user's report-writing playbook; a CTF writeup isn't.
func TestWriteupFollowsThePlaybook(t *testing.T) {
	if !tools.JailWorks() {
		t.Skip("bubblewrap not usable here")
	}
	for task, want := range map[string]bool{"look at the orders page": true, "CTF: find the flag in this challenge": false} {
		r := newChat(t, "", reply("", "cat orders"), reply("answer-ok", ""), reply("answer-ok", ""), reply("# Report", ""), reply("# Report", ""))
		book := filepath.Join(r.opts.Home, ".osm", "skills", "report-writing")
		os.MkdirAll(book, 0o755)
		os.WriteFile(filepath.Join(book, "SKILL.md"), []byte("MY-HOUSE-STYLE"), 0o644)
		r.start()
		r.typeKeys(task + "\r")
		r.waitFor(t, "answer-ok")
		r.typeKeys("/writeup r.md\r")
		r.waitFor(t, "saved ")
		time.Sleep(100 * time.Millisecond)
		r.exit(t)
		last := fmt.Sprint(r.fake.bodies[len(r.fake.bodies)-1]["messages"])
		if strings.Contains(last, "How to write a report:") != want {
			t.Errorf("%q: playbook in the prompt: %v, want %v\n%s", task, !want, want, last[:min(len(last), 400)])
		}
	}
}
