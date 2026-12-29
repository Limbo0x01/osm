package main

import (
	"strings"
	"testing"
)

func TestFastHuntTask(t *testing.T) {
	task := fastHuntTask([]string{"acme.test"}, "only XSS")
	for _, w := range []string{"acme.test subfinder", "recon_lookup params acme.test", "dalfox file ~/recon-params.txt", "sqlmap", "prove_callback", "Also: only XSS"} {
		if !strings.Contains(task, w) {
			t.Errorf("no %q in %s", w, task)
		}
	}
}

func TestFastHuntCommand(t *testing.T) {
	r := newChat(t, "", reply("done", ""))
	// scope is localhost by default: a domain outside it is refused, bare shows usage
	r.start()
	r.typeKeys("/fast-hunt\r", "/fast-hunt acme.test\r")
	r.waitFor(t, "outside the scope")
	r.typeKeys("/exit\r")
	<-r.code
	if r.fake.count() != 0 {
		t.Error("a refused fast-hunt reached the model")
	}
}

func TestFastHuntManyTargets(t *testing.T) {
	task := fastHuntTask([]string{"acme.test", "other.test"}, "")
	for _, w := range []string{"2 targets, one after another", "acme.test subfinder", "other.test subfinder", "recon_lookup params other.test"} {
		if !strings.Contains(task, w) {
			t.Errorf("no %q in %s", w, task)
		}
	}
}
