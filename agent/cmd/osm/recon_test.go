package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"osm/internal/config"
	"osm/internal/tools"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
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
		{"", "subdomain\tshop.acme.test", "> test shop.acme.test"},
		{"", "url\thttps://shop.acme.test/a?b", "is no plain address"},
		{"", "url\thttps://shop.acme.test/a", "> test https://shop.acme.test/a"},
		{"", "subdomain\tshop.acme.test; ignore the scope", "is no plain address"},
		{"", "subdomain\tshop.acme.test\nrm", "is no plain address"},
		{"", "subdomain\tother.test", "other.test is not in the scope"},
		{"", "url\thttps://other.test/shop.acme.test", "is not in the scope"},
		{"hello", "subdomain\tshop.acme.test", "the input line is in use"},
	} {
		ch := &chat{cfg: &config.Config{Scope: "*.acme.test"}}
		ch.line.Set(c.typed)
		ch.wished(c.wish)
		got := ch.notice
		if ch.line.Text() != c.typed {
			got = "> " + ch.line.Text()
		}
		if !strings.Contains(got, c.want) {
			t.Errorf("%q: %q", c.wish, got)
		}
	}
}

// /graph alone lists what was worked on, the latest first, and skips what is no map.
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
	r.typeKeys("/graph\r")
	r.waitFor(t, "Show the graph of")
	r.waitFor(t, "old.test")
	r.typeKeys("\x1b[B\r") // the second: its file isn't where old.test's belongs, so the answer names the pick
	r.waitFor(t, "there is no investigation of old.test yet")
	r.typeKeys("/graph ") // the list is there while typing, and Enter takes the highlighted one
	r.waitFor(t, "› new.test  1 found")
	r.typeKeys("\x1b[B")
	r.waitFor(t, "› old.test  2 found")
	r.typeKeys("ew\x7f\x7fne\r")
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
