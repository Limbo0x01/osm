package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"osm/internal/bounty"
	"osm/internal/config"
	"osm/internal/tools"
)

// A CTF's workspace: no platform is asked for, and the agent gets what a challenge needs.
func TestACTFWorkspace(t *testing.T) {
	t.Setenv(config.WorkspaceEnv, "")
	fakeNpx(t)
	r := newChat(t, "", reply("looking", ""), reply("as a CTF", ""))
	r.opts.Choose = true
	for _, n := range []string{"hunt-plan", "ctf-web", "sql-injection"} {
		d := filepath.Join(r.opts.Home, ".osm", "skills", n)
		os.MkdirAll(d, 0o700)
		os.WriteFile(filepath.Join(d, "SKILL.md"), []byte("about "+n+"\n"), 0o600)
	}
	r.start()
	r.waitFor(t, "What are you working on?")
	r.then(t, "name your first workspace", "\x1b[B", "\r")
	r.then(t, "workspace quals (CTF)", "quals\r")
	r.waitFor(t, "where the challenges run")
	r.waitFor(t, "2 for this, of 3")
	r.waitFor(t, "type yes: ")
	r.then(t, "saved rea", "yes\r")
	r.then(t, "starts on the challenge in this folder", "run\r")
	r.then(t, "looking", "\x15", "hello there\r")
	body := r.body(0)
	for _, w := range []string{"for CTF challenges", "ctf-web, sql-injection", "job_start"} {
		if !strings.Contains(body, w) {
			t.Errorf("the agent didn't get %q", w)
		}
	}
	for _, w := range []string{"for bug bounty", "ctf-web, hunt-plan", "/fast-hunt DOMAIN", "hackerone (", "\"name\":\"prove_xss\""} {
		if strings.Contains(body, w) {
			t.Errorf("the agent got %q", w)
		}
	}

	// the same one for bug bounty: the other half, and /ctf still works there
	r.then(t, "What are you working on?", "/workspace setup\r")
	r.then(t, "Who manages the program?", "\x1b[A", "\r")
	r.then(t, "workspace quals (bug bounty, Sherlock)", "sherlock\r")
	r.waitFor(t, "type yes: ")
	r.then(t, "not added", "\r")
	r.then(t, "as a CTF", "/ctf easy one\r")
	if b := r.body(1); !strings.Contains(b, "job_start") || strings.Contains(b, "hunt-plan, sql-injection") {
		t.Error("/ctf in a bug bounty workspace isn't a CTF")
	}
	r.exit(t)
	cfg, err := config.LoadIn(r.cfgPath, "quals")
	if err != nil || cfg.Kind != tools.Bounty || cfg.Platform != "Sherlock" || len(cfg.MCP["rea"].Command) == 0 {
		t.Errorf("saved %+v %v", cfg, err)
	}
}

// then types keys and waits for what they bring up, also when the same words were on the screen before.
func (r *chatRig) then(t *testing.T, want string, keys ...string) {
	t.Helper()
	from := len(r.screen())
	r.typeKeys(keys...)
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if s := r.screen(); len(s) > from && strings.Contains(s[from:], want) {
			return
		}
	}
	t.Fatalf("no %q after %q in:\n%s", want, keys, r.screen()[from:])
}

func (r *chatRig) body(i int) string {
	r.fake.mu.Lock()
	defer r.fake.mu.Unlock()
	if len(r.fake.bodies) <= i {
		return ""
	}
	b, _ := json.Marshal(r.fake.bodies[i])
	return string(b)
}

// A platform whose programs osm can read leads to the program's scope; one that isn't in the list gets its name asked.
func TestAPlatformLeadsToTheScope(t *testing.T) {
	t.Setenv(config.WorkspaceEnv, "")
	fakeNpx(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `[{"id":"acme","name":"Acme","targets":{"in_scope":[{"target":"*.example.com","type":"wildcard"}],"out_of_scope":[]}}]`)
	}))
	defer srv.Close()
	d, ch := bounty.DataURL, bounty.ChangedURL
	bounty.DataURL, bounty.ChangedURL = srv.URL+"/%s", srv.URL+"/%s"
	defer func() { bounty.DataURL, bounty.ChangedURL = d, ch }()
	r := newChat(t, "")
	r.opts.Choose = true
	r.start()
	r.waitFor(t, "What are you working on?")
	r.then(t, "name your first workspace", "\r")
	r.then(t, "Who manages the program?", "one\r")
	// back to the name: nothing is made yet
	r.then(t, "name your first workspace", "\x1b")
	if l := config.Workspaces(r.cfgPath); len(l) != 0 {
		t.Errorf("made already: %v", l)
	}
	r.then(t, "Who manages the program?", "two\r")
	r.then(t, "name or address at YesWeHack", "yeswe\r")
	r.then(t, "To replace the scope, type yes: ", "acme\r")
	r.then(t, "scope: *.example.com", "yes\r")
	r.waitFor(t, "as you. type yes: ")
	r.then(t, "not added", "\r")
	r.then(t, "What are you working on?", "/ws new three\r")
	r.then(t, "Who manages the program?", "\r")
	r.then(t, "its name: ", "other\r")
	r.then(t, "workspace three (bug bounty, My Platform)", "My Platform\r")
	r.waitFor(t, "as you. type yes: ")
	r.then(t, "not added", "\r")
	r.exit(t)
	if cfg, err := config.LoadIn(r.cfgPath, "two"); err != nil || cfg.Platform != "YesWeHack" || !strings.HasPrefix(cfg.Scope, "*.example.com") {
		t.Errorf("%+v %v", cfg, err)
	}
}

func TestFocusTables(t *testing.T) {
	for _, p := range platforms {
		if p.ref != "" && !strings.EqualFold(p.ref, p.name) {
			t.Errorf("%s is imported as %s", p.name, p.ref)
		}
	}
	for f, l := range forFocus {
		for _, n := range l {
			if presets[n].server == nil {
				t.Errorf("%s: no preset %s", f, n)
			}
		}
		for _, n := range elsewhere[f] {
			if !isCommand(n) {
				t.Errorf("%s: no command %s", f, n)
			}
		}
	}
	if platforms[0].name != selfManaged {
		t.Error("self-managed comes first")
	}
	theirs, h1 := servers(&config.Config{Target: config.Target{Kind: tools.CTF}})
	if theirs != nil || h1 != nil {
		t.Error("HackerOne in a CTF")
	}
	if len(commandsFor("")) != len(commands) {
		t.Error("without a workspace every command is listed")
	}
}
