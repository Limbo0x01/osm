package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// After a command, what was worked on and typed before is offered. Nothing is sent that the user hasn't seen on the line.
func TestCommandsOfferEarlierWork(t *testing.T) {
	r := newChat(t, "", reply("Nothing stood out.", ""))
	os.MkdirAll(reconDir(r.opts.Home), 0o700)
	os.WriteFile(filepath.Join(reconDir(r.opts.Home), "old.test.json"), []byte(`{"target":"old.test","assets":[{}]}`), 0o600)
	r.start()
	r.typeKeys("/scope *.acme.test acme.test\r", "/steps 12\r", "/rules header X-Key: s3cret\r")
	r.waitFor(t, "per message: 12")
	r.typeKeys("/fast-hunt ")
	r.waitFor(t, "› acme.test  in the scope")
	r.waitFor(t, "old.test  outside the scope")
	r.typeKeys("\r") // fills it in
	r.typeKeys(" only XSS")
	if r.fake.count() != 0 {
		t.Fatal("a hunt started that wasn't on the line")
	}
	r.typeKeys("\r")
	r.waitFor(t, "done in")
	if s := r.fake.sent(t, 0); !strings.Contains(s, "Fast hunt on acme.test") || !strings.Contains(s, "Also: only XSS") {
		t.Error("not the hunt on the line:", s)
	}
	r.typeKeys("/fast-hunt\r")
	r.waitFor(t, "which domain?")
	if r.fake.count() != 1 {
		t.Error("a hunt nobody named a domain for")
	}
	r.typeKeys("\x15/steps ")
	r.waitFor(t, "› 12  typed before")
	r.typeKeys("2\r") // Enter alone sends what was typed, not the suggestion
	r.waitFor(t, "per message: 2")
	r.typeKeys("/rules ", "\x15")
	r.exit(t)
	if strings.Contains(r.screen(), "s3cret  typed before") {
		t.Error("an earlier line with a key was shown")
	}
}

func TestScopeDomains(t *testing.T) {
	if s := strings.Join(scopeDomains("*.acme.test,acme.test !blog.acme.test 127.0.0.0/8 ::1 10.0.0.1 localhost shop.test"), " "); s != "acme.test shop.test" {
		t.Error(s)
	}
}
