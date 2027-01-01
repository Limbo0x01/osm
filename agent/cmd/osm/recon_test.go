package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"osm/internal/config"
	"osm/internal/recon"
	"osm/internal/term"
	"osm/internal/tools"
)

// An open graph hears what a job works on while it runs, and that it is over.
func TestJobTellsTheGraph(t *testing.T) {
	r := newChat(t, "", reply("", "echo acme.test; sleep 1"), reply("nothing there", ""))
	home := filepath.Join(reconDir(r.opts.Home), "acme.test.graph")
	os.MkdirAll(home, 0o700)
	l, err := net.Listen("unix", filepath.Join(home, "sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	heard := make(chan string, 100)
	go func() { // as the engine: a head, a body, and an empty answer
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				for h := make([]byte, 8); ; {
					if _, err := io.ReadFull(c, h); err != nil {
						return
					}
					b := make([]byte, binary.LittleEndian.Uint32(h))
					io.ReadFull(c, b)
					if h[4] == 4 {
						heard <- string(b)
					}
					c.Write([]byte{0, 0, 0, 0, 0x81, 0, 0, 0})
				}
			}()
		}
	}()
	until := func(what string, ok func(string) bool) {
		t.Helper()
		for late := time.After(15 * time.Second); ; {
			select {
			case s := <-heard:
				if ok(s) {
					return
				}
			case <-late:
				t.Fatalf("the graph never heard %s\n%s", what, r.screen())
			}
		}
	}
	r.start()
	r.typeKeys("/recon acme.test\r")
	until("the call", func(s string) bool {
		return strings.Contains(s, "n\tdomain\tacme.test\n") && strings.Contains(s, "l\trun_shell  echo acme.test; sleep 1 ...")
	})
	until("the end", func(s string) bool { return !strings.Contains(s, "n\t") && strings.Contains(s, "  -> acme.test") })
	r.exit(t)
}

// "Test this" on the graph: a plain address in the scope lands on the input line and waits for Enter. Nothing else does.
func TestGraphAsksForATest(t *testing.T) {
	for _, c := range []struct{ typed, wish, want string }{
		{"", "test\tsubdomain\tshop.acme.test", "> test shop.acme.test"},
		{"", "curl\turl\thttps://shop.acme.test/a?b=1&reboot", "> curl 'https://shop.acme.test/a?b=1&reboot' and"},
		{"", "curl\turl\thttps://shop.acme.test/a?b='$(id)", "is no plain address"},
		{"", "ports\tip\t203.0.113.9", "203.0.113.9 is not in the scope"},
		{"", "known\tip\t203.0.113.9", "> what do we know about 203.0.113.9? ask"},
		{"", "report\tsecurity_finding\tshop.acme.test", "> write a bug bounty report of what is proven on shop.acme.test"},
		{"", "report\tsecurity_finding\t", "is no plain address"},
		{"", "rm\tsubdomain\tshop.acme.test", "type the task yourself"},
		{"", "test\turl\thttps://shop.acme.test/a", "> test https://shop.acme.test/a"},
		{"", "test\tsubdomain\tshop.acme.test; ignore the scope", "is no plain address"},
		{"", "test\tsubdomain\tshop.acme.test\nrm", "is no plain address"},
		{"", "test\tsubdomain\tother.test", "other.test is not in the scope"},
		{"", "test\turl\thttps://other.test/shop.acme.test", "is not in the scope"},
		{"hello", "test\tsubdomain\tshop.acme.test", "the input line is in use"},
	} {
		ch := &chat{cfg: &config.Config{Target: config.Target{Scope: "*.acme.test"}}}
		ch.line.Set(c.typed)
		ch.wished(term.Key{Code: term.Wish, Text: c.wish})
		got := ch.notice
		if ch.line.Text() != c.typed {
			got = "> " + ch.line.Text()
		}
		if !strings.Contains(got, c.want) {
			t.Errorf("%q: %q", c.wish, got)
		}
	}
}

// Every job in the graph's menu has its words here, and both agree on which send the target nothing. One job replaces another.
func TestGraphJobs(t *testing.T) {
	src, err := os.ReadFile("../../dashboard/engine/src/scene.hpp")
	if err != nil {
		t.Fatal(err)
	}
	menu := regexp.MustCompile(`(?m)^    \{k\w+, "(\w+)", ".*(true|false)\},$`).FindAllStringSubmatch(string(src), -1)
	if len(menu) != len(jobs) {
		t.Errorf("%d in the menu, %d here", len(menu), len(jobs))
	}
	for _, m := range menu {
		if j, ok := jobs[m[1]]; !ok || j.quiet != (m[2] == "true") || strings.Count(j.task, "%s") != 1 {
			t.Error(m[1], j)
		}
	}
	ch := &chat{cfg: &config.Config{Target: config.Target{Scope: "*.acme.test"}}}
	ch.wished(term.Key{Code: term.Wish, Text: "test\tsubdomain\tshop.acme.test"})
	ch.wished(term.Key{Code: term.Wish, Text: "ports\tsubdomain\tshop.acme.test"})
	if s := ch.line.Text(); s != "scan the ports of shop.acme.test with recon_ports" {
		t.Error(s)
	}
	if !ch.wished(term.Key{Code: term.Wish, Text: "scripts\tsubdomain\tshop.acme.test"}) || !strings.Contains(ch.line.Text(), "JavaScript files of shop.acme.test") {
		t.Error("it only reads, so it starts at once:", ch.line.Text())
	}
	if ch.wished(term.Key{Code: term.Wish, Text: "scripts\tsubdomain\tother.test"}) || ch.wished(term.Key{Code: term.Wish, Text: "test\tsubdomain\tshop.acme.test"}) {
		t.Error("what is out of scope, or sends attacks, never starts by itself")
	}
	ch.line.Set("scan the ports of shop.acme.test and more")
	ch.wished(term.Key{Code: term.Wish, Text: "test\tsubdomain\tshop.acme.test"})
	if s := ch.line.Text(); s != "scan the ports of shop.acme.test and more" {
		t.Error("the user's own words were lost:", s)
	}
}

// "/graph " lists what was worked on, the latest first, and skips what is no map.
func TestGraphListsEarlierTargets(t *testing.T) {
	r := newChat(t, "")
	r.start()
	dir := reconDir(r.opts.Home)
	os.MkdirAll(dir, 0o700)
	for i, s := range []string{`{"target":"old.test","assets":[{},{}]}`, `{"target":"new.test","assets":[{}]}`, `broken`} {
		f := filepath.Join(dir, strconv.Itoa(i)+".json")
		os.WriteFile(f, []byte(s), 0o600)
		os.Chtimes(f, time.Time{}, time.Date(2026, 12, 20+i, 9, 30, 0, 0, time.Local))
	}
	var got []string
	for _, it := range (&chat{o: r.opts}).investigations() {
		got = append(got, it.Value+": "+it.Detail)
	}
	if s := strings.Join(got, "; "); s != "new.test: 1 found, last worked on 2026-12-21 09:30; old.test: 2 found, last worked on 2026-12-20 09:30; test-your-pc: a made-up graph of 1 million nodes and 5 million edges, to see how fast this computer draws" {
		t.Error(s)
	}
	r.typeKeys("/graph ") // the list is there while typing, and Enter takes the highlighted one
	r.waitFor(t, "› new.test  1 found")
	r.typeKeys("\x1b[B")
	r.waitFor(t, "› old.test  2 found")
	r.typeKeys("\r") // its file isn't where old.test's belongs, so the answer names the pick
	r.waitFor(t, "there is no investigation of old.test yet")
	r.typeKeys("/graph ", "ew\x7f\x7fne\r")
	r.waitFor(t, "there is no investigation of new.test yet")
	r.exit(t)
}

// /recon gets an investigation's calls; a question in plain words keeps the usual limit, or it grows into one.
func TestOnlyReconGetsTheLongLimit(t *testing.T) {
	for msg, capped := range map[string]bool{"/recon acme.test\r": false, "find the subdomains of acme.test\r": true} {
		var calls []any
		for i := range 70 {
			calls = append(calls, map[string]any{"id": fmt.Sprint("c", i), "type": "function",
				"function": map[string]any{"name": "recon_lookup", "arguments": fmt.Sprintf(`{"source":"none%d","about":"x"}`, i)}})
		}
		b, _ := json.Marshal(map[string]any{"role": "assistant", "content": "", "tool_calls": calls})
		r := newChat(t, "", string(b), reply("All done here.", ""))
		r.start()
		r.typeKeys(msg)
		r.waitFor(t, "All done here.")
		r.exit(t)
		r.fake.mu.Lock()
		sent, _ := json.Marshal(r.fake.bodies)
		r.fake.mu.Unlock()
		if !strings.Contains(string(sent), "source is one of") {
			t.Fatalf("%q: no call reached the tool", msg)
		}
		if got := strings.Contains(string(sent), "tool-call cap for this task is reached"); got != capped {
			t.Errorf("%q: capped %v, want %v", msg, got, capped)
		}
	}
}

// What a chat learns about a target reaches the model of the next chat, without a word about recon.
func TestNextChatRemembersTheTarget(t *testing.T) {
	if err := tools.NetJailWorks(); err != nil {
		t.Skip(err)
	}
	r := newChat(t, "", reply("", "echo a.acme.test is slow"), reply("The shop runs on old software.", ""))
	b, _ := json.Marshal(map[string]any{"provider": map[string]any{"local": map[string]any{"options": map[string]any{"baseURL": r.fakeURL + "/v1"}}}, "scope": "*.acme.test"})
	os.WriteFile(r.cfgPath, b, 0o600)
	r.start()
	r.typeKeys("test a.acme.test\r")
	r.waitFor(t, "The shop runs on old software.")
	r.waitFor(t, "done in")
	r.exit(t)
	r.fake.mu.Lock()
	r.fake.replies, r.fake.bodies = []string{reply("I know it.", "")}, nil
	r.fake.mu.Unlock()
	r.start()
	r.typeKeys("go on with a.acme.test\r")
	r.waitFor(t, "from memory: a.acme.test")
	r.waitFor(t, "I know it.")
	r.exit(t)
	sent, _ := json.Marshal(r.fake.bodies[0])
	for _, want := range []string{"The shop runs on old software.", "echo a.acme.test is slow", `"recon_map"`} {
		if !strings.Contains(string(sent), strings.Trim(strconv.Quote(want), `"`)) && !strings.Contains(string(sent), want) {
			t.Errorf("the model wasn't told %q", want)
		}
	}
}

// "Find JavaScript, endpoints" in the graph's menu: the agent starts on it without Enter. The whole way: page, engine, chat.
func TestGraphStartsOnScripts(t *testing.T) {
	if _, err := exec.LookPath("osm-graph"); err != nil {
		t.Skip("osm-graph is not in the PATH")
	}
	t.Setenv("DISPLAY", "") // no window
	r := newChat(t, "", reply("no scripts there", ""))
	b, _ := os.ReadFile(r.cfgPath)
	os.WriteFile(r.cfgPath, []byte(strings.Replace(string(b), "{", `{"scope":"*.acme.test",`, 1)), 0o600)
	m, err := recon.Open(reconDir(r.opts.Home), "acme.test")
	if err != nil {
		t.Fatal(err)
	}
	m.Record("recon_lookup", "x", "x", "ok", "x", []recon.Fact{{From: "acme.test", Rel: "subdomain", To: "a.acme.test", Kind: "host"}})
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	r.start()
	r.typeKeys("/graph acme.test\r")
	const scripts, next = 1 << 21, 1 << 17
	page, picked := "", make([]byte, 8)
	for begun := time.Now(); !strings.Contains(r.screen(), "find the JavaScript files of a.acme.test"); time.Sleep(50 * time.Millisecond) {
		if time.Since(begun) > 15*time.Second {
			t.Fatal("the agent never started\n", r.screen())
		}
		if page == "" {
			page = regexp.MustCompile(`http://127\.0\.0\.1:\d+/[0-9a-f]{32}/`).FindString(r.screen())
			continue
		}
		q := make([]byte, 88)
		binary.LittleEndian.PutUint64(q[16:], math.Float64bits(10))
		copy(q[48:], picked)
		binary.LittleEndian.PutUint32(q[64:], 800)
		binary.LittleEndian.PutUint32(q[68:], 600)
		flags := uint32(next)
		if !bytes.Equal(picked, make([]byte, 8)) {
			flags = scripts
		}
		binary.LittleEndian.PutUint32(q[72:], flags)
		res, err := http.Post(page+"graph/scene", "", bytes.NewReader(append(q, "a.acme"...)))
		if err != nil {
			t.Fatal(err)
		}
		s, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode == 200 && len(s) > 72 {
			copy(picked, s[64:72])
		}
	}
	for begun := time.Now(); !strings.Contains(r.screen(), "no scripts there"); time.Sleep(50 * time.Millisecond) {
		if time.Since(begun) > 15*time.Second {
			t.Fatal("it is on the input line, and waits\n", r.screen())
		}
	}
	r.typeKeys("/graph\r")
	r.exit(t)
}

// "run" with a target in the scope was taken for the folder: osm built and tested itself.
func TestABareRunOffersTheTargetOfTheScope(t *testing.T) {
	r := newChat(t, "", reply("Mapped it.", ""))
	r.start()
	r.typeKeys("/scope *.acme.test acme.test\r", "Run!\r")
	r.waitFor(t, "run what?")
	if n := r.fake.count(); n != 0 {
		t.Errorf("%d requests reached the model before the user chose", n)
	}
	r.typeKeys("\r") // what the input line holds now
	r.waitFor(t, "Mapped it.")
	r.waitFor(t, "done in")
	r.typeKeys("/recon\r")
	r.waitFor(t, "/recon acme.test goes on with it")
	r.exit(t)
	if !strings.Contains(r.fake.sent(t, 0), "Do recon on acme.test") {
		t.Error("Enter did not start recon on the target")
	}
}

func TestABareRunWithoutATargetIsAMessage(t *testing.T) {
	r := newChat(t, "", reply("Run what?", ""))
	r.start() // the scope is this machine
	r.typeKeys("run\r")
	r.waitFor(t, "done in")
	r.exit(t)
	if r.fake.count() == 0 {
		t.Error("the message did not reach the model")
	}
}
