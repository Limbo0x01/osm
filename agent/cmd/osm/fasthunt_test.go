package main

import (
	"strings"
	"testing"
)

func TestFastHunt(t *testing.T) {
	r := newChat(t, "", reply("Nothing stood out.", ""))
	r.start()
	r.typeKeys("/fast-hunt\r", "/fast-hunt acme.test\r") // the scope is this machine
	r.waitFor(t, "outside the scope")
	if r.fake.count() != 0 {
		t.Error("a refused hunt reached the model")
	}
	r.typeKeys("/scope acme.test *.acme.test\r", "/fast-hunt Acme.test only XSS\r")
	r.waitFor(t, "Nothing stood out.")
	r.waitFor(t, "done in")
	r.typeKeys("/status\r")
	r.waitFor(t, "10 steps a message") // the hunt's own limit ended with it
	r.exit(t)
	sent := r.fake.sent(t, 0)
	for _, w := range []string{`acme.test subfinder`, "recon_lookup archive acme.test", "osm-params.txt", "Also: only XSS"} {
		if !strings.Contains(sent, w) {
			t.Errorf("the model isn't told %q", w)
		}
	}
	if strings.Contains(sent, "This is an investigation") {
		t.Error("a quick hunt came with the instructions for an investigation")
	}
}
