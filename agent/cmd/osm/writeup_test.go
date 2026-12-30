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
