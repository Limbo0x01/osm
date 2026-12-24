package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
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
