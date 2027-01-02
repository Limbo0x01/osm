package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"osm/internal/bounty"
	"osm/internal/config"
	"osm/internal/term"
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
	r.then(t, "name your first workspace", "\x1b[C", "\r")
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
	r.then(t, "Who manages the program?", "\x1b[D", "\r")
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
	for _, m := range tools.Missions {
		for _, n := range m.MCP {
			if presets[n].server == nil {
				t.Errorf("%s: no preset %s", m.ID, n)
			}
		}
		for _, n := range strings.Fields(m.Less) {
			if !isCommand(n) {
				t.Errorf("%s: no command %s", m.ID, n)
			}
		}
		if _, _, _, err := ctfPlan(t.TempDir(), strings.TrimPrefix(m.Kits, "all")); err != nil {
			t.Errorf("%s: %v", m.ID, err)
		}
	}
	for _, l := range [][]term.Item{missionItems(""), modes} {
		for _, it := range l {
			b := it.Box
			if b == nil || b.Color == "" || b.Tag == "" || len(b.Small) != 5 || len(b.Large) > 8 || len(b.Huge) > 13 {
				t.Errorf("%s: no whole box", it.Label)
				continue
			}
			for _, s := range append(slices.Clone(b.Small), strings.Fields(b.Name+" "+b.Tag)...) {
				if len(s) > 11 {
					t.Errorf("%s: too wide for a small box: %q", it.Label, s)
				}
			}
			for _, s := range b.Huge {
				if len(s) > 28 {
					t.Errorf("%s: too wide: %q", it.Label, s)
				}
			}
			for _, s := range b.Large {
				if len(s) > 19 {
					t.Errorf("%s: too wide: %q", it.Label, s)
				}
			}
		}
	}
	for w := 15; w <= 240; w += 3 { // the real pictures stay inside their boxes
		for h := 7; h <= 60; h++ {
			l := term.List{Title: "t", Items: missionItems("")}
			out := l.DrawBoxes(w, h, func(_, s string) string { return s })
			for _, s := range out {
				if len(out) > h || term.StrWidth(s) > w {
					t.Fatalf("%dx%d: %d lines, %q", w, h, len(out), s)
				}
			}
			all := strings.Join(out, "\n")
			if w >= 165 && h >= 40 && !strings.Contains(all, "pwn3d") || w == 114 && h == 28 && !strings.Contains(all, "w1n") {
				t.Errorf("%dx%d: the pictures are smaller than they could be", w, h)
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

// Each mission reaches the agent: its method, what osm lacks for it, its tools and its commands. Switching starts a new conversation,
// and one that is resumed after a switch hears of the new mission.
func TestEveryMissionSetsUpTheAgent(t *testing.T) {
	t.Setenv(config.WorkspaceEnv, "")
	fakeNpx(t)
	var replies []string
	for range len(tools.Missions) + 1 {
		replies = append(replies, reply("understood", ""))
	}
	r := newChat(t, "", replies...)
	r.opts.Choose = true
	r.start()
	r.waitFor(t, "What are you working on?")
	r.then(t, "name your first workspace", "\x1b[C", "\r")
	r.then(t, "type yes: ", "w\r")
	r.then(t, "not added", "\r")
	order := append(tools.Missions[2:], tools.Missions[0], tools.Missions[1])
	for i, m := range order {
		if m.ID == tools.Bounty {
			r.then(t, "Who manages the program?", "/mission bounty\r")
			r.then(t, "Ready for bug bounty, Self-managed", "\r")
		} else {
			r.then(t, "Ready for "+m.Short, "/mission "+m.ID+"\r")
		}
		if len(m.MCP) > 0 {
			r.waitFor(t, "MCP servers")
			r.typeKeys("\x1b") // the question about servers, if there is one
			time.Sleep(50 * time.Millisecond)
		}
		r.then(t, "understood", "\x15", "hello there\r")
		body := r.body(i)
		var sent struct {
			Messages []struct{ Role, Content string }
			Tools    []struct{ Function struct{ Name string } }
		}
		json.Unmarshal([]byte(body), &sent)
		if len(sent.Messages) != 2 { // nothing of the last mission's conversation
			t.Fatalf("%s: %d messages", m.ID, len(sent.Messages))
		}
		system, have := sent.Messages[0].Content, ""
		for _, x := range sent.Tools {
			have += " " + x.Function.Name
		}
		if !strings.Contains(system, m.How) || !strings.Contains(system, m.Lacks) {
			t.Errorf("%s: the agent didn't get its method", m.ID)
		}
		for _, o := range tools.Missions {
			if o.ID != m.ID && strings.Contains(system, o.How) {
				t.Errorf("%s: the agent got the method of %s too", m.ID, o.ID)
			}
		}
		for _, n := range strings.Fields(m.Less) {
			if strings.Contains(system, "| "+n+" ") {
				t.Errorf("%s: %s is listed", m.ID, n)
			}
		}
		for _, g := range tools.Groups() {
			first, _, _ := strings.Cut(g[1], ",")
			if want := slices.Contains(strings.Fields(m.Ready), g[0]); strings.Contains(have+" ", " "+first+" ") != want {
				t.Errorf("%s: tools %s", m.ID, have)
			}
		}
		if cfg, err := config.LoadIn(r.cfgPath, "w"); err != nil || cfg.Focus() != m.ID {
			t.Errorf("%s: saved %v %v", m.ID, cfg.Focus(), err)
		}
	}
	r.then(t, "already", "/mission ctf\r")
	r.then(t, "usage: /mission", "/mission nonsense\r")
	r.then(t, "Ready for DFIR", "/mission dfir\r")
	r.typeKeys("\x1b")
	r.then(t, "Resume a conversation", "/resume\r")
	r.then(t, "resumed:", "\r")
	r.then(t, "understood", "go on\r")
	if b := r.body(len(order)); !strings.Contains(b, "in place of what was said before") || !strings.Contains(b, "what happened, when, and how sure") {
		t.Error("a resumed conversation still has the old mission")
	}
	r.exit(t)
}

// At the start: the mission, where to work, the workspace. The browser opens only when it is picked, and its cards change the mission
// in step with the terminal.
func TestWhereToWork(t *testing.T) {
	t.Setenv(config.WorkspaceEnv, "")
	t.Setenv("DISPLAY", ":0")
	t.Setenv("SSH_CONNECTION", "")
	t.Setenv("SSH_TTY", "")
	fakeNpx(t)
	opened := make(chan string, 9)
	defer func(old func(string) error) { openBrowser = old }(openBrowser)
	openBrowser = func(u string) error { opened <- u; return nil }
	r := newChat(t, "")
	r.opts.Choose, r.opts.Modes = true, true
	r.start()
	r.waitFor(t, "What are you working on?")
	r.then(t, "Where do you want to work?", "7")
	r.then(t, "What are you working on?", "\x1b") // back
	r.then(t, "Where do you want to work?", "7")
	if len(opened) != 0 {
		t.Error("the browser opened unasked")
	}
	r.then(t, "name your first workspace", "2")
	v := r.viewer(t, <-opened)
	v.until("the question", func() bool { return v.state.Menu && len(v.missions) == 10 })
	if c := v.do(map[string]any{"Mission": "ctf"}); c != http.StatusConflict {
		t.Errorf("a card under another question: %d", c)
	}
	r.then(t, "Ready for malware analysis", "sample\r")
	r.typeKeys("\x1b")
	r.waitFor(t, "osm in your browser: "+v.url)
	v.until("the mission", func() bool { return v.state.Mission == "malware" && !v.state.Menu })
	if c := v.do(map[string]any{"Mission": "nonsense"}); c != http.StatusBadRequest {
		t.Errorf("no such mission: %d", c)
	}
	if c := v.do(map[string]any{"Mission": "blueteam", "Always": true}); c != http.StatusNoContent {
		t.Errorf("switching: %d", c)
	}
	r.waitFor(t, "Ready for blue team")
	r.typeKeys("\x1b")
	v.until("the other mission", func() bool { return v.state.Mission == "blueteam" && v.state.Startup == "blueteam" && !v.state.Menu })
	r.then(t, "What are you working on?", "/mission\r") // the cards answer the terminal's question too
	v.until("the cards", func() bool { return v.state.Choosing })
	if c := v.do(map[string]any{"Mission": "dfir"}); c != http.StatusNoContent {
		t.Errorf("a card: %d", c)
	}
	r.waitFor(t, "Ready for DFIR")
	r.typeKeys("\x1b")
	v.until("the third mission", func() bool { return v.state.Mission == "dfir" && !v.state.Menu })
	r.then(t, "the graph is empty", "/graph\r") // in the panel that is open
	r.then(t, "the panel is closed", "/graph\r")
	r.exit(t)

	// with a mission for every start, only where to work is asked. The graph's window: this test has no graph-view beside it
	os.Setenv(config.WorkspaceEnv, "")
	r = r.again()
	r.start()
	r.waitFor(t, "Where do you want to work?")
	if strings.Contains(r.screen(), "What are you working on?") {
		t.Error("it asks for the mission")
	}
	r.then(t, "name of the new workspace", "3") // none for the blue team
	r.then(t, "What are you working on?", "\x1b")
	r.then(t, "Where do you want to work?", "6")
	r.then(t, "+ new workspace", "3")
	r.then(t, "no window here", "\r")
	r.then(t, "asks for the mission when it starts", "/mission default off\r")
	r.exit(t)
	if len(opened) != 0 {
		t.Error("the browser opened")
	}
}
