package main

import (
	"encoding/binary"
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
