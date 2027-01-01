package main

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"osm/internal/config"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"osm/internal/scope"
	"osm/internal/tools"
)

func TestGoalInTheChat(t *testing.T) {
	if !tools.JailWorks() {
		t.Skip("bubblewrap not usable here")
	}
	r := newChat(t, "", reply("", "echo hi > out.txt; cat out.txt"), reply("out.txt is written", ""), reply("GOAL: NOT MET: out.txt lacks a second line", ""),
		reply("", "echo ho >> out.txt; cat out.txt"), reply("both lines are there", ""), reply("GOAL: MET", ""))
	r.start()
	r.typeKeys("/goal\r")
	r.waitFor(t, "at most 10 rounds")
	r.typeKeys("/goal max 4\r")
	r.waitFor(t, "a goal takes at most 4 rounds")
	r.typeKeys("/goal look at http://evil.test/ please\r")
	r.waitFor(t, "http://evil.test/ is outside the scope")
	r.typeKeys("/goal write two lines to out.txt\r")
	r.waitFor(t, "round 2 of 4. Missing: out.txt lacks a second line")
	r.waitFor(t, "goal reached after 2 rounds")
	r.exit(t)
	if b, _ := os.ReadFile(filepath.Join(r.opts.Cwd, "out.txt")); string(b) != "hi\nho\n" {
		t.Fatalf("out.txt: %q", b)
	}
}

func TestNeedsProofAndOutside(t *testing.T) {
	for goal, want := range map[string]bool{"find an IDOR on http://127.0.0.1/": true, "get the flag": true, "write a parser": false, "fix the bug in a.py": false} {
		if needsProof(goal) != want {
			t.Errorf("%q: %v", goal, !want)
		}
	}
	sc, _ := scope.Parse("127.0.0.0/8")
	if outside(sc, "test http://127.0.0.1:80/a.") != "" || outside(sc, "test (http://10.0.0.1/a)") == "" {
		t.Error("outside")
	}
}

func TestGuideReaderWaitsForWholeLines(t *testing.T) {
	p := filepath.Join(t.TempDir(), "g")
	read := guideReader(p, "the goal\n\nThe user added: old news")
	os.WriteFile(p, []byte("\"old news\"\n"), 0o600)
	if got := read(); got != nil {
		t.Fatalf("told twice: %q", got)
	}
	read = guideReader(p, "")
	os.Remove(p)
	add := func(s string) {
		f, _ := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		f.WriteString(s)
		f.Close()
	}
	if read() != nil {
		t.Fatal("no file yet")
	}
	add("\"one\\ntwo\"\n\"thr")
	if got := read(); len(got) != 1 || got[0] != "one\ntwo" {
		t.Fatalf("%q", got)
	}
	add("ee\"\n")
	if got := read(); len(got) != 1 || got[0] != "three" {
		t.Fatalf("%q", got)
	}
	if read() != nil {
		t.Fatal("read twice")
	}
}

type rpc struct {
	t   *testing.T
	in  io.WriteCloser
	out *bufio.Reader
	id  int
}

func (r *rpc) ask(method, params string) string {
	r.t.Helper()
	r.id++
	b, _ := json.Marshal(r.id)
	io.WriteString(r.in, `{"jsonrpc":"2.0","id":`+string(b)+`,"method":"`+method+`","params":`+params+"}\n")
	l, err := r.out.ReadString('\n')
	if err != nil {
		r.t.Fatal(err)
	}
	return l
}

// tool: the text a tool answered with.
func (r *rpc) tool(name, args string) (text string, isErr bool) {
	r.t.Helper()
	l := r.ask("tools/call", `{"name":"`+name+`","arguments":`+args+`}`)
	var m struct {
		Result struct {
			Content []struct{ Text string }
			IsError bool
		}
	}
	if err := json.Unmarshal([]byte(l), &m); err != nil || len(m.Result.Content) != 1 {
		r.t.Fatalf("%v: %s", err, l)
	}
	return m.Result.Content[0].Text, m.Result.IsError
}

// A one-shot run uses the window the server has, unless -ctx says otherwise.
func TestOneShotAsksForTheWindow(t *testing.T) {
	if !tools.JailWorks() {
		t.Skip("bubblewrap not usable here")
	}
	exe := filepath.Join(t.TempDir(), "osm")
	if out, err := exec.Command("go", "build", "-o", exe, ".").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	srv := httptest.NewServer(&fakeLLM{replies: []string{reply("no idea", ""), reply("no idea", ""), reply("the-spare-says", "")}}) // its window: 100000
	defer srv.Close()
	home := t.TempDir()
	t.Setenv("HOME", home)
	for want, args := range map[string][]string{"context 100000 tokens": nil, "context 9000 tokens": {"-ctx", "9000"}} {
		out, _ := exec.Command(exe, append(args, "-dir", t.TempDir(), "-task", "decode it", "-attempts", "1", "-endpoint", srv.URL+"/v1")...).CombinedOutput()
		if !strings.Contains(string(out), want) {
			t.Errorf("no %q in: %s", want, out)
		}
	}
	// a supervised goal is such a run: a model that is refused hands over to the fallback here too
	refused := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "bad key", http.StatusUnauthorized) }))
	defer refused.Close()
	os.MkdirAll(filepath.Join(home, ".osm"), 0o700)
	os.WriteFile(filepath.Join(home, ".osm", "config.json"), []byte(`{"fallback":["spare"],"provider":{"spare":{"options":{"baseURL":"`+srv.URL+`/v1"}}}}`), 0o600)
	out, _ := exec.Command(exe, "-dir", t.TempDir(), "-task", "decode it", "-attempts", "1", "-endpoint", refused.URL+"/v1").CombinedOutput()
	if !strings.Contains(string(out), "going on with spare") || !strings.Contains(string(out), "the-spare-says") {
		t.Errorf("the fallback didn't take over: %s", out)
	}
}

// The whole way: a supervisor speaks MCP to osm, which runs the built program on a goal against a scripted model.
func TestMCPServerRunsAndGuidesAGoal(t *testing.T) {
	if !tools.JailWorks() {
		t.Skip("bubblewrap not usable here")
	}
	exe := filepath.Join(t.TempDir(), "osm")
	if out, err := exec.Command("go", "build", "-o", exe, ".").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	home, work := t.TempDir(), t.TempDir()
	hold := filepath.Join(work, "hold")
	os.WriteFile(hold, nil, 0o644)
	f := &fakeLLM{replies: []string{reply("", "while [ -e hold ]; do sleep 0.1; done; echo secret-key-123 | tee a.txt"), reply("a.txt is written", ""), reply("GOAL: MET", "")}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	os.MkdirAll(filepath.Join(home, ".osm"), 0o700)
	os.WriteFile(filepath.Join(home, ".osm", "config.json"), []byte(`{"provider":{"local":{"options":{"baseURL":"`+srv.URL+`/v1","apiKey":"secret-key-123"}}}}`), 0o600)
	t.Setenv("HOME", home)
	t.Setenv("OSM_ENDPOINT", "")
	old, _ := os.Getwd()
	os.Chdir(work)
	defer os.Chdir(old)
	s := &goalServer{home: home, exe: exe, args: []string{"-kill", filepath.Join(home, "KILL"), "-home", t.TempDir()}}
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	ended := make(chan struct{})
	go func() { s.serve(context.Background(), inR, outW); close(ended) }()
	r := &rpc{t: t, in: inW, out: bufio.NewReader(outR)}

	if l := r.ask("initialize", `{"protocolVersion":"2025-03-26"}`); !strings.Contains(l, `"2025-03-26"`) || !strings.Contains(l, "supervise") {
		t.Fatal(l)
	}
	io.WriteString(inW, `{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n")
	if l := r.ask("tools/list", `{}`); strings.Count(l, "inputSchema") != 5 {
		t.Fatal(l)
	}
	if x, bad := r.tool("status", `{}`); !bad || !strings.Contains(x, "no goal yet") {
		t.Fatal(x)
	}
	if x, bad := r.tool("start_goal", `{"goal":"find bugs on http://evil.test/"}`); !bad || !strings.Contains(x, "outside the scope") {
		t.Fatal(x)
	}
	if x, bad := r.tool("start_goal", `{"goal":"x","workspace":"nope"}`); !bad || !strings.Contains(x, "no workspace nope") {
		t.Fatal(x)
	}
	t.Setenv(config.WorkspaceEnv, "")
	if err := config.Create(filepath.Join(home, ".osm", "config.json"), "lab", "", ""); err != nil {
		t.Fatal(err)
	}
	if x, bad := r.tool("start_goal", `{"goal":"write a.txt","workspace":"lab"}`); bad || !strings.Contains(x, "started") || !strings.Contains(x, "workspace: lab") {
		t.Fatal(x)
	}
	if x, bad := r.tool("start_goal", `{"goal":"another"}`); !bad || !strings.Contains(x, "still running") {
		t.Fatal(x)
	}
	if x, bad := r.tool("guide", `{"text":"and make it blue"}`); bad {
		t.Fatal(x)
	}
	os.Remove(hold)
	x, _ := r.tool("status", `{"wait_s":30}`)
	if !strings.Contains(x, "ENDED (met)") || !strings.Contains(x, "a.txt is written") {
		t.Fatal(x)
	}
	if x, _ = r.tool("status", `{"call":"e1"}`); !strings.Contains(x, "[masked]") || strings.Contains(x, "secret-key-123") {
		t.Fatalf("a key reached the supervisor: %s", x)
	}
	f.mu.Lock()
	guided, _ := json.Marshal(f.bodies[1])
	f.mu.Unlock()
	if !strings.Contains(string(guided), "and make it blue") {
		t.Fatalf("the guidance never arrived: %s", guided)
	}
	if m, _ := filepath.Glob(filepath.Join(home, ".osm", "runs", "*", "checkpoints", "1")); len(m) != 1 {
		t.Fatal("no copy of the work folder")
	}

	// a goal ends when its supervisor goes away
	os.WriteFile(hold, nil, 0o644)
	f.mu.Lock()
	f.replies = []string{reply("", "while [ -e hold ]; do sleep 0.1; done")}
	f.mu.Unlock()
	if x, bad := r.tool("start_goal", `{"goal":"wait"}`); bad {
		t.Fatal(x)
	}
	inW.Close()
	select {
	case <-ended:
	case <-time.After(20 * time.Second):
		t.Fatal("still serving")
	}
	if _, alive, g, _, _ := s.look(); alive || g == nil || g.Status != "stopped" {
		t.Fatalf("alive %v, %+v", alive, g)
	}

	// and goes on in a later session, with what it knew
	f.mu.Lock()
	f.bodies, f.replies = nil, []string{reply("the wait is over", ""), reply("GOAL: MET", "")}
	f.mu.Unlock()
	inR, inW = io.Pipe()
	outR, outW = io.Pipe()
	defer inW.Close()
	s = &goalServer{home: home, exe: exe, args: s.args}
	go s.serve(context.Background(), inR, outW)
	r = &rpc{t: t, in: inW, out: bufio.NewReader(outR)}
	if x, bad := r.tool("resume", `{"text":"don't wait"}`); bad || !strings.Contains(x, "goal: wait") {
		t.Fatal(x)
	}
	if x, _ := r.tool("status", `{"wait_s":30}`); !strings.Contains(x, "ENDED (met)") || !strings.Contains(x, "after 2 rounds") {
		t.Fatal(x)
	}
	f.mu.Lock()
	first, _ := json.Marshal(f.bodies[0])
	f.mu.Unlock()
	if !strings.Contains(string(first), "Round 2") || !strings.Contains(string(first), "don't wait") {
		t.Fatalf("it began anew: %s", first)
	}
	if x, bad := r.tool("resume", `{}`); !bad || !strings.Contains(x, "no goal of this folder") {
		t.Fatal(x)
	}
}
