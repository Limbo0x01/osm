package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"osm/internal/bounty"
	"osm/internal/config"
)

// The user sees what a program's scope makes, and only a typed yes takes it.
func TestScopeImport(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `[{"id":"acme","name":"Acme \u001b]52;c;eA==\u0007\u202e","targets":{"in_scope":[{"target":"*.example.com","type":"wildcard"},{"target":"https://a.example.org/\u001b[2Jx","type":"api"}],
"out_of_scope":[{"target":"https://pay.example.com/refund","type":"other"}]}}, {"id":"empty","name":"Empty","targets":{"in_scope":[{"target":"all","type":"api"}],"out_of_scope":[]}}]`)
	}))
	defer srv.Close()
	d, ch := bounty.DataURL, bounty.ChangedURL
	bounty.DataURL, bounty.ChangedURL = srv.URL+"/%s", srv.URL+"/%s"
	defer func() { bounty.DataURL, bounty.ChangedURL = d, ch }()

	r := newChat(t, "")
	r.start()
	now := func() string {
		cfg, err := config.Load(r.cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		return cfg.Scope
	}
	r.typeKeys("/scope old.example.com\r")
	r.waitFor(t, "scope: old.example.com")
	for _, c := range [][2]string{{"/scope import\r", "name a public program"}, {"/scope import yeswehack:nobody\r", "has no public program nobody"}, {"/scope import yeswehack:empty\r", "nothing in the program's scope"}} {
		r.typeKeys(c[0])
		r.waitFor(t, c[1])
	}
	for _, no := range []string{"y\r", "\r", "\x03"} {
		r.typeKeys("/scope import yeswehack:acme\r")
		r.waitFor(t, "type yes: ")
		r.typeKeys(no)
		r.waitFor(t, "the scope is unchanged")
		r.typeKeys("/steps 12\r")
		r.waitFor(t, "tool steps per message: 12")
		if now() != "old.example.com" {
			t.Fatalf("%q changed the scope to %s", no, now())
		}
	}
	r.typeKeys("/scope import yeswehack:acme\r")
	r.waitFor(t, "type yes: ")
	r.typeKeys("yes\r")
	r.waitFor(t, "scope: *.example.com,!pay.example.com")
	r.exit(t)
	if !strings.HasPrefix(now(), "*.example.com,!pay.example.com,!10.0.0.0/8,") {
		t.Error(now())
	}
	out := r.out.String()
	for _, w := range []string{"Allowed (1): *.example.com", "https://pay.example.com/refund: excluded as a whole: pay.example.com", "only a part of the host", "age unknown"} {
		if !strings.Contains(out, w) {
			t.Error("not shown:", w)
		}
	}
	for _, w := range []string{"\x1b]52", "\x1b[2Jx", "\u202e"} {
		if strings.Contains(out, w) {
			t.Errorf("%q reached the terminal", w)
		}
	}
}
