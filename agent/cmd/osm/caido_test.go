package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"osm/internal/caido"
	"osm/internal/config"
)

// Connect, take over a scope, make an account from a browsed request, set the program's rules, disconnect.
func TestCaidoInTheChat(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Query string }
		json.NewDecoder(r.Body).Decode(&q)
		has := func(s string) bool { return strings.Contains(q.Query, s) }
		switch {
		case has("authenticationState"):
			io.WriteString(w, `{"data":{"authenticationState":{"allowGuests":true}}}`)
		case has("loginAsGuest"):
			io.WriteString(w, `{"data":{"loginAsGuest":{"token":{"accessToken":"tok-caido-1"}}}}`)
		case has("scopes"):
			io.WriteString(w, `{"data":{"scopes":[{"name":"Acme","allowlist":["*.acme.test"],"denylist":["blog.acme.test"]},{"name":"odd","allowlist":["*acme*"],"denylist":[]}]}}`)
		case has("request(id"):
			io.WriteString(w, `{"data":{"request":{"id":"7","method":"GET","host":"app.acme.test","port":443,"path":"/me","query":"","isTls":true,"raw":"R0VUIC9tZSBIVFRQLzEuMQ0KSG9zdDogYXBwLmFjbWUudGVzdA0KQ29va2llOiBzaWQ9czNrcmV0LWxvZ2luDQoNCg=="}}}`)
		default:
			io.WriteString(w, `{"data":{"runtime":{"version":"0.59.0"},"currentProject":{"project":{"name":"acme-project"}}}}`)
		}
	}))
	defer srv.Close()
	r := newChat(t, "")
	r.start()
	r.typeKeys("/caido\r")
	r.waitFor(t, "not connected")
	r.typeKeys("/caido connect " + srv.URL + "\r")
	r.waitFor(t, "project: acme-project")
	r.typeKeys("/caido scope\r")
	r.waitFor(t, "*.acme.test  not blog.acme.test")
	r.typeKeys("/accounts from 7 bob\r")
	r.waitFor(t, "is outside the scope")
	r.typeKeys("/caido scope odd\r")
	r.waitFor(t, "can't take over")
	r.typeKeys("/caido scope acme\r")
	r.waitFor(t, "scope: *.acme.test,!blog.acme.test")
	r.typeKeys("/accounts from 7 bob\r")
	r.waitFor(t, "a value only bob may see")
	r.typeKeys("bob@x.test\r")
	r.waitFor(t, "saved bob, for scope")
	r.typeKeys("/rules header X-Bug-Bounty: limbo\r")
	r.waitFor(t, "every request carries X-Bug-Bounty")
	r.typeKeys("/rules rate 5\r")
	r.waitFor(t, "at most 5 requests a second")
	cfg, _ := config.Load(r.cfgPath)
	if a := cfg.Accounts["bob"]; a.Headers["Cookie"] != "sid=s3kret-login" || cfg.Caido == nil || cfg.Caido.Token != "tok-caido-1" || cfg.Rate != 5 {
		t.Fatalf("saved %+v, caido %+v", a, cfg.Caido)
	}
	r.typeKeys("/caido off\r")
	r.waitFor(t, "disconnected")
	if o := r.out.String(); strings.Contains(o, "s3kret") || strings.Contains(o, "tok-caido") {
		t.Error("a login was shown")
	}
	r.exit(t)
	if cfg, _ := config.Load(r.cfgPath); cfg.Caido != nil {
		t.Errorf("still there: %+v", cfg.Caido)
	}
}

func TestScopeListNeverGuesses(t *testing.T) {
	for _, bad := range []caido.Scope{{Allowlist: []string{"*"}}, {Allowlist: []string{"a.test,evil.test"}}, {Allowlist: []string{"a.test"}, Denylist: []string{"admin.*"}},
		{Allowlist: []string{"!a.test"}}, {}} {
		if l, err := scopeList(bad); err == nil {
			t.Errorf("%+v became %q", bad, l)
		}
	}
}
