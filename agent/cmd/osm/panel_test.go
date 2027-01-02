package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"osm/internal/config"
	"osm/internal/recon"
	"osm/internal/term"
	"osm/internal/tools"
)

// viewer is a page without a browser: it follows the panel's events as panel.js does.
type viewer struct {
	t        *testing.T
	url      string
	mu       sync.Mutex
	hist     []string
	block    []string
	state    panelView
	raw      string // all of it
	labels   []string
	missions []tools.Mission
	next     []nextStep
	targets  int
	over     bool
}

var panelURL = regexp.MustCompile(`http://127\.0\.0\.1:\d+/[0-9a-f]{32}/`)

func (r *chatRig) panel(t *testing.T) *viewer {
	t.Helper()
	r.waitFor(t, "osm in your browser: open http")
	return r.viewer(t, panelURL.FindString(r.screen()))
}

func (r *chatRig) viewer(t *testing.T, url string) *viewer {
	t.Helper()
	v := &viewer{t: t, url: url}
	res, err := http.Get(v.url + "events")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { res.Body.Close() })
	go func() {
		in := bufio.NewReader(res.Body)
		event := ""
		for {
			l, err := in.ReadString('\n')
			v.mu.Lock()
			if v.over = err != nil; v.over {
				v.mu.Unlock()
				return
			}
			v.raw += l
			if e, ok := strings.CutPrefix(l, "event: "); ok {
				event = strings.TrimSpace(e)
			} else if d, ok := strings.CutPrefix(l, "data: "); ok {
				v.take(event, []byte(d))
			}
			v.mu.Unlock()
		}
	}()
	return v
}

func (v *viewer) take(event string, data []byte) {
	switch event {
	case "commands":
		var cs []struct{ Label, Detail string }
		json.Unmarshal(data, &cs)
		for _, c := range cs {
			v.labels = append(v.labels, c.Label+" "+c.Detail)
		}
	case "missions":
		json.Unmarshal(data, &v.missions)
	case "screen":
		var s struct {
			At, Drop     int
			Lines, Block []string
		}
		json.Unmarshal(data, &s)
		if s.Drop < 0 {
			v.hist, s.Drop = nil, 0
		}
		v.hist, v.block = slices.Replace(v.hist, s.At, s.At+s.Drop, s.Lines...), s.Block
	case "state":
		v.state = panelView{}
		json.Unmarshal(data, &v.state)
	case "next":
		var n struct{ Steps []nextStep }
		json.Unmarshal(data, &n)
		v.next = n.Steps
	case "targets":
		v.targets++
	}
}

func (v *viewer) until(what string, ok func() bool) {
	v.t.Helper()
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		v.mu.Lock()
		done := ok()
		v.mu.Unlock()
		if done {
			return
		}
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.t.Fatalf("the page never showed %s\n%s\n---\n%s\n%+v", what, strings.Join(v.hist, "\n"), strings.Join(v.block, "\n"), v.state)
}

func (v *viewer) shows(s string) func() bool {
	return func() bool {
		return strings.Contains(ansiRE.ReplaceAllString(strings.Join(append(slices.Clone(v.hist), v.block...), "\n"), ""), s)
	}
}

func (v *viewer) do(a map[string]any) int {
	v.t.Helper()
	b, _ := json.Marshal(a)
	res, err := http.Post(v.url+"do", "", strings.NewReader(string(b)))
	if err != nil {
		v.t.Fatal(err)
	}
	res.Body.Close()
	return res.StatusCode
}

// The page has every command that osm has, takes keys as the terminal does, and tells no secrets.
func TestPanelIsTheTerminal(t *testing.T) {
	r := newChat(t, "")
	b, _ := json.Marshal(map[string]any{"provider": map[string]any{"local": map[string]any{"options": map[string]any{"baseURL": r.fakeURL + "/v1", "apiKey": "sk-hidden"}}},
		"scope": "*.acme.test", "accounts": map[string]any{"alice": map[string]any{"headers": map[string]string{"Cookie": "sid=hidden"}, "private": []string{"hidden@acme.test"}}}})
	os.WriteFile(r.cfgPath, b, 0o600)
	r.start()
	r.typeKeys("/graph\r")
	v := r.panel(t)
	v.until("the commands and the state", func() bool { return v.labels != nil && v.state.Accounts != nil && v.targets > 0 })
	for _, it := range commands {
		if !slices.Contains(v.labels, it.Label+" "+it.Detail) {
			t.Error("the page lacks", it.Label)
		}
	}
	if s := v.state; s.Mode != "yolo" || s.Think != "high" || !slices.Equal(s.Scope, []string{"*.acme.test"}) || !slices.Equal(s.Accounts, []string{"alice"}) || s.Busy != "" {
		t.Errorf("%+v", s)
	}
	v.do(map[string]any{"Keys": "/mode au"})
	v.until("what was typed", v.shows("> /mode au"))
	v.do(map[string]any{"Keys": "to\r"})
	v.until("the new mode", func() bool { return v.state.Mode == "auto" })
	v.do(map[string]any{"Keys": "my own words"}) // a button leaves them alone
	v.do(map[string]any{"Run": "/rules rate 5"})
	v.until("the rule", func() bool { return strings.Contains(strings.Join(v.state.Rules, ""), "at most 5 requests") })
	v.until("the words again", v.shows("> my own words"))
	v.do(map[string]any{"Keys": "\x15/models\r"}) // a menu, and a key in it
	v.until("the menu", v.shows("m2"))
	v.do(map[string]any{"Keys": "\x1b"})
	v.until("the prompt", func() bool { return !v.state.Menu })
	v.do(map[string]any{"Run": "/clear"})
	v.until("an empty screen", func() bool { return !v.shows("/rules rate 5")() })
	for _, a := range []map[string]any{{"Run": "!id"}, {"Run": "hello"}, {"Run": "/mode ask\n!id"}, {}, {"Keys": ""}} {
		if code := v.do(a); code != 400 {
			t.Errorf("%v: %d", a, code)
		}
	}
	if v.mu.Lock(); strings.Contains(v.raw, "hidden") {
		t.Error("a secret is on the page")
	}
	v.mu.Unlock()

	// Only this address, asked by this page.
	root := v.url[:strings.Index(v.url[7:], "/")+7]
	for _, c := range []struct {
		url, host, origin string
		want              int
	}{{v.url, "", "", 200}, {v.url + "panel.js", "", root, 200}, {v.url, "evil.test", "", 403}, {v.url, "", "http://evil.test", 403}, {v.url, "", "null", 403},
		{root + "/", "", "", 404}, {root + "/events", "", "", 404}, {v.url + "evidence?id=e1", "", "", 404}} {
		q, _ := http.NewRequest("GET", c.url, nil)
		if q.Host = c.host; c.origin != "" {
			q.Header.Set("Origin", c.origin)
		}
		res, err := http.DefaultClient.Do(q)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != c.want || res.StatusCode == 200 && !strings.Contains(res.Header.Get("Content-Security-Policy"), "script-src 'self'") {
			t.Errorf("%+v: %d %v", c, res.StatusCode, res.Header)
		}
	}
	v.do(map[string]any{"Run": "/graph"})
	v.until("its end", func() bool { return v.over })
	r.exit(t)
}

// A target that has no map opens nothing; without one, the panel opens as it is.
func TestPanelWithoutAMap(t *testing.T) {
	r := newChat(t, "")
	r.start()
	r.typeKeys("/graph nobody.test\r")
	r.waitFor(t, "there is no investigation of nobody.test yet")
	if panelURL.MatchString(r.screen()) {
		t.Error("a panel that nobody asked for")
	}
	r.typeKeys("/graph\r")
	v := r.panel(t)
	v.do(map[string]any{"Run": "/graph nobody.test"}) // from the page: it stays
	v.until("why not", v.shows("> /graph nobody.test"))
	v.do(map[string]any{"Run": "/steps 7"})
	v.until("a panel that still works", v.shows("> /steps 7"))
	r.exit(t)
}

// A click answers the question it was made for, and no other. The proof of a finding is there to read.
func TestPanelAnswersQuestions(t *testing.T) {
	if !tools.JailWorks() {
		t.Skip("bubblewrap not usable here")
	}
	r := newChat(t, "", reply("", "echo one > a.txt"), reply("", "base64 -d cipher.txt; seq -f row%g 101 109"), reply("The flag is OSM{in_the_box}", ""))
	r.start()
	r.typeKeys("/mode ask\r", "/graph\r")
	v := r.panel(t)
	v.do(map[string]any{"Keys": "decode cipher.txt\r"})
	ask := func(cmd string) int {
		v.until("the question about "+cmd, func() bool {
			return v.state.Question != nil && v.state.Question.Text == cmd && v.state.Busy != ""
		})
		return v.state.Question.ID
	}
	first := ask("echo one > a.txt")
	for _, a := range []map[string]any{{"Run": "/mode yolo"}, {"Put": "/scope *.acme.test"}, {"Put": "any"}} { // no click while it waits: an "a" would be yes to everything
		if code := v.do(a); code != 409 {
			t.Error(a, code)
		}
	}
	v.do(map[string]any{"Keys": "\x15\x1b[200~any\x1b[201~"}) // nor one that came just before the page knew of the question
	time.Sleep(200 * time.Millisecond)
	if ask("echo one > a.txt") != first || v.state.Mode != "ask" {
		t.Error("a click answered the question")
	}
	v.do(map[string]any{"Answer": "n", "Ask": first})
	second := ask("base64 -d cipher.txt; seq -f row%g 101 109")
	v.do(map[string]any{"Answer": "y", "Ask": first}) // a late click on the first
	v.do(map[string]any{"Answer": "x", "Ask": second})
	time.Sleep(300 * time.Millisecond)
	if ask("base64 -d cipher.txt; seq -f row%g 101 109") != second {
		t.Error("another question")
	}
	v.do(map[string]any{"Answer": "y", "Ask": second})
	v.until("the finding", func() bool { return len(v.state.Findings) == 1 && v.state.Findings[0].OK })
	res, err := http.Get(v.url + "evidence?id=" + v.state.Findings[0].Proof)
	if err != nil {
		t.Fatal(err)
	}
	proof, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if !strings.Contains(string(proof), "OSM{in_the_box}") || !strings.Contains(string(proof), "base64 -d") {
		t.Errorf("%s", proof)
	}
	if _, err := os.Stat(filepath.Join(r.opts.Cwd, "a.txt")); err == nil {
		t.Error("what was denied has run")
	}
	v.until("the offer of a lesson", func() bool {
		return v.state.Question != nil && v.state.Question.ID == 0 && strings.Contains(v.state.Question.Text, "lesson?") && v.state.Busy == ""
	})
	if code := v.do(map[string]any{"Run": "/report"}); code != 409 {
		t.Error("a command that nobody would have seen:", code)
	}
	v.do(map[string]any{"Keys": "n"})
	v.until("the prompt", func() bool { return v.state.Question == nil && !v.state.Menu })
	if code := v.do(map[string]any{"Run": "/findings"}); code != 204 {
		t.Error(code)
	}
	v.until("the findings", v.shows("(proof "))
	if v.shows("row108")() {
		t.Error("long output isn't folded")
	}
	v.mu.Lock()
	at := slices.IndexFunc(v.hist, func(l string) bool { return strings.Contains(ansiRE.ReplaceAllString(l, ""), "● Bash(base64") })
	v.mu.Unlock()
	v.do(map[string]any{"Open": at})
	v.until("the whole output", v.shows("row108"))
	v.do(map[string]any{"Open": at})
	v.until("the folded output", func() bool { return !v.shows("row108")() })
	r.exit(t)
}

// While a job runs, buttons do what typed lines would: at once if they can, else after it. A next step starts with a click.
func TestPanelDuringAJob(t *testing.T) {
	if err := tools.NetJailWorks(); err != nil {
		t.Skip(err)
	}
	t.Setenv("DISPLAY", "")
	r := newChat(t, "", reply("", "sleep 3"), reply("first done", ""), reply("second done", ""))
	b, _ := json.Marshal(map[string]any{"provider": map[string]any{"local": map[string]any{"options": map[string]any{"baseURL": r.fakeURL + "/v1"}}}, "scope": "*.acme.test"})
	os.WriteFile(r.cfgPath, b, 0o600)
	m, err := recon.Open(reconDir(r.opts.Home), "acme.test")
	if err != nil {
		t.Fatal(err)
	}
	m.Record("recon_lookup", "x", "x", "ok", "x", []recon.Fact{{From: "acme.test", Rel: "subdomain", To: "a.acme.test", Kind: "host"}})
	m.Record("http_request", "curl -s -i https://a.acme.test/", "http_request", "ok", "HTTP/1.1 200 OK\n\n", nil)
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	r.start()
	r.typeKeys("/graph\r")
	v := r.panel(t)
	v.do(map[string]any{"Keys": "wait a little\r"})
	v.until("the job's command", v.shows("sleep 3")) // before that, ask mode would ask about it
	v.do(map[string]any{"Run": "/mode ask"})
	v.until("the mode, at once", func() bool { return v.state.Mode == "ask" && v.state.Busy != "" })
	v.do(map[string]any{"Run": "/scope *.acme.test b.test"})
	v.until("that it waits", v.shows("(queued)"))
	v.do(map[string]any{"Run": "/steps 7"})
	v.until("the new scope, after the job", func() bool { return v.state.Busy == "" && len(v.state.Scope) == 2 })
	v.do(map[string]any{"Start": "test\tsubdomain\tother.test"})
	v.until("that it is out of scope", v.shows("other.test is not in the scope"))
	v.do(map[string]any{"Start": "test\tsubdomain\ta.acme.test; id"})
	v.until("that it is no address", v.shows("no plain address"))
	v.do(map[string]any{"Start": "test\tsubdomain\ta.acme.test"})
	v.until("the second job", v.shows("second done"))
	r.exit(t)
}

// The steps a page offers come from the map, and each can be started as it stands there.
func TestPanelsNextSteps(t *testing.T) {
	home := t.TempDir()
	m, err := recon.Open(reconDir(home), "acme.test")
	if err != nil {
		t.Fatal(err)
	}
	var facts []recon.Fact
	for i := range 3 {
		facts = append(facts, recon.Fact{From: "acme.test", Rel: "subdomain", To: fmt.Sprintf("admin%d.acme.test", i), Kind: "host"})
	}
	m.Record("recon_lookup", "x", "x", "ok", "x", facts)
	m.Record("http_request", "curl -s -i https://admin1.acme.test/", "http_request", "ok", "HTTP/1.1 200 OK\n\n", nil)
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	c := &chat{o: chatOpts{Home: home}, cfg: &config.Config{Target: config.Target{Scope: "*.acme.test"}}}
	c.shareScope()
	c.noGraph, c.graphOf = func() {}, "acme.test"
	var n nextSteps
	steps := n.of(c, "acme.test", "", "")["Steps"].([]nextStep)
	if len(steps) < 3 || steps[0].Task != "test admin1.acme.test" || !strings.HasPrefix(steps[len(steps)-1].Do, "lead\t") {
		t.Fatalf("%+v", steps)
	}
	for _, s := range steps {
		c.line.Set("")
		want := s.Task
		if id, ok := strings.CutPrefix(s.Do, "lead\tlead\t"); ok {
			want = "work on lead #" + id + " of acme.test until it is settled: recon_map has it"
		}
		if !c.wished(term.Key{Code: term.Start, Text: s.Do}) || c.line.Text() != want {
			t.Errorf("%+v: %q %q", s, c.line.Text(), c.notice)
		}
	}
	if s := n.of(c, "", "", "")["Steps"].([]nextStep); s != nil {
		t.Error("steps without a map:", s)
	}
}

// /graph opens during a job, without a name on the map that job works on, and again closes it.
func TestGraphDuringAJob(t *testing.T) {
	if !tools.JailWorks() {
		t.Skip("bubblewrap not usable here")
	}
	t.Setenv("DISPLAY", "") // no window
	r := newChat(t, "", reply("", "sleep 5"), reply("job-over", ""))
	r.start()
	r.typeKeys("/recon acme.test\r")
	r.waitFor(t, "sleep 5")
	time.Sleep(300 * time.Millisecond) // the reply is in, the command runs
	r.typeKeys("/graph\r")
	v := r.panel(t)
	if s := r.screen(); !strings.Contains(s, "the graph of acme.test is open") && !strings.Contains(s, "the graph isn't built yet") {
		t.Error("not the job's map")
	}
	r.typeKeys("/graph\r")
	v.until("its end", func() bool { return v.over })
	if strings.Contains(r.screen(), "job-over") {
		t.Error("it waited for the job")
	}
	r.waitFor(t, "done in")
	r.exit(t)
}

// With a scope there is a graph before any work, and it goes with the scope and with the hunt.
func TestGraphOfTheScope(t *testing.T) {
	t.Setenv("DISPLAY", "") // no window
	if _, err := exec.LookPath("osm-graph"); err != nil {
		t.Skip("osm-graph is not in the PATH")
	}
	r := newChat(t, "", reply("nothing there", ""))
	r.start()
	r.typeKeys("/graph\r") // only this machine: a page without a graph
	v := r.panel(t)
	r.typeKeys("/scope 127.0.0.1 *.acme.test shop.test\r")
	on := func(target string) func() bool { return func() bool { return v.state.Target == target } }
	v.until("the first domain of the scope", on("acme.test"))
	r.typeKeys("/scope *.acme.test shop.test new.test\r")
	r.typeKeys("/fast-hunt shop.test\r")
	v.until("the hunt's", on("shop.test"))
	r.waitFor(t, "done in")
	r.typeKeys("/scope other.test\r")
	v.until("the new scope's", on("other.test"))
	r.exit(t)
	if b, _ := os.ReadFile(filepath.Join(reconDir(r.opts.Home), "acme.test.json")); len(b) == 0 || strings.Contains(string(b), "shop.test") {
		t.Errorf("the scope belongs in the picture, not in the map: %s", b)
	}
}

// A workspace without a target: its graph is empty, takes in a colleague's map, and is that target's from then on.
func TestEmptyGraphTakesAMap(t *testing.T) {
	t.Setenv("DISPLAY", "") // no window
	t.Setenv(config.WorkspaceEnv, "")
	if _, err := exec.LookPath("osm-graph"); err != nil {
		t.Skip("osm-graph is not in the PATH")
	}
	fakeNpx(t)
	ann := t.TempDir()
	m, err := recon.Open(ann, "acme.test")
	if err != nil {
		t.Fatal(err)
	}
	m.Record("recon_probe", "a.acme.test", "recon_probe", "ok", "HTTP/2 200", []recon.Fact{{To: "a.acme.test", Kind: "host"}})
	file, err := m.Share(func(s string) string { return s })
	if err != nil {
		t.Fatal(err)
	}
	r := newChat(t, "")
	r.start()
	r.makeWorkspace(t, "one")
	r.typeKeys("/graph\r")
	v := r.panel(t)
	on := func(target string) func() bool { return func() bool { return v.state.Target == target } }
	v.until("an empty graph", on("empty graph"))
	ask := func(method, body string) (int, string) {
		req, _ := http.NewRequest(method, v.url+"graph/import?name=ann.json", strings.NewReader(body))
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}
	if code, said := ask("GET", ""); code != 200 || !strings.Contains(said, "This graph is empty") {
		t.Error("the page doesn't say what to do:", code, said)
	}
	for body, want := range map[string]string{"<items></items>": "no items", `{"target":"x.test"}`: "no map of osm", `{"target":"test-your-pc","assets":[{"kind":"org","name":"x"}]}`: "made-up",
		`{"target":"a\n/yolo","assets":[{"kind":"org","name":"x"}]}`: "names no target"} {
		if code, said := ask("POST", body); code != 400 || !strings.Contains(said, want) {
			t.Errorf("%s: %d %s", body, code, said)
		}
	}
	burp, err := os.ReadFile("../../internal/recon/testdata/acme.burp")
	if err != nil {
		t.Fatal(err)
	}
	if code, said := ask("POST", string(burp)); code != 409 || !strings.Contains(said, `{"Name":"acme.test","Items":`) {
		t.Error("whose hosts are in Burp's file:", code, said)
	}
	if left, _ := filepath.Glob(filepath.Join(reconDir(r.opts.Home), "*.json")); len(left) > 0 {
		t.Error("a refused file left a map:", left)
	}
	if code, said := ask("POST", string(file)); code != 200 || !strings.Contains(said, "imported from ann.json: 1 new assets") {
		t.Fatal(code, said)
	}
	v.until("the imported map", on("acme.test"))
	r.waitFor(t, "the scope is still only this machine")
	if code, said := ask("GET", ""); code != 200 || said != "" {
		t.Error("a graph with something in it calls itself empty:", said)
	}
	r.makeWorkspace(t, "two")
	v.until("the next workspace starts empty", on("empty graph"))
	r.typeKeys("/workspace one\r")
	v.until("the first one remembers", on("acme.test"))
	r.typeKeys("/scope shop.acme.test\r")
	r.waitFor(t, "scope: shop.acme.test")
	r.typeKeys("/graph\r")
	r.waitFor(t, "the panel is closed")
	r.exit(t)
	if left, _ := filepath.Glob(filepath.Join(reconDir(r.opts.Home), "*.json")); len(left) != 1 || filepath.Base(left[0]) != "acme.test.json" {
		t.Error("a scope inside the imported target got a map of its own:", left)
	}
}

// A command that waits for the job is shown, can be taken back, and doesn't start because the job was stopped.
func TestQueuedCanBeTakenBack(t *testing.T) {
	if !tools.JailWorks() {
		t.Skip("bubblewrap not usable here")
	}
	r := newChat(t, "", reply("", "sleep 20"))
	r.start()
	r.typeKeys("/graph\r")
	v := r.panel(t)
	r.typeKeys("work\r")
	r.waitFor(t, "sleep 20")
	waits := func(s string) {
		v.until("waiting: "+s, func() bool { return v.state.Busy != "" && v.state.Queued == s })
	}
	v.do(map[string]any{"Put": "/compact"})
	v.do(map[string]any{"Keys": "\r"})
	waits("/compact")
	if code := v.do(map[string]any{"Put": "/report"}); code != 409 {
		t.Error("a click that is lost without a word:", code)
	}
	v.do(map[string]any{"Keys": "\x7f"})
	waits("")
	v.do(map[string]any{"Keys": "\r"})
	waits("/compact")
	v.do(map[string]any{"Keys": "\x1b"})
	v.until("the prompt with the line on it", func() bool { return v.state.Busy == "" && v.shows("> /compact")() })
	time.Sleep(200 * time.Millisecond)
	if strings.Contains(r.screen(), "compacted") || strings.Contains(r.screen(), "nothing to compact") {
		t.Error("Stop started what waited")
	}
	r.typeKeys("\x15")
	r.exit(t)
}
