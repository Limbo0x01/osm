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
	r.typeKeys("/caido connect " + srv.URL + "\r")
	r.waitFor(t, "already logged in")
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

// Connected without an open project: the user reads what to do, the model hears it too, and a job that runs out of steps
// still ends with an answer.
func TestCaidoWithoutAProject(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		switch q := string(b); {
		case strings.Contains(q, "authenticationState"):
			io.WriteString(w, `{"data":{"authenticationState":{"allowGuests":true}}}`)
		case strings.Contains(q, "loginAsGuest"):
			io.WriteString(w, `{"data":{"loginAsGuest":{"token":{"accessToken":"tok-caido-1"}}}}`)
		case strings.Contains(q, "currentProject"):
			io.WriteString(w, `{"data":{"runtime":{"version":"0.59.0"},"currentProject":null}}`)
		default:
			io.WriteString(w, `{"data":null,"errors":[{"message":"Operation error","extensions":{"CAIDO":{"code":"INTERNAL"}}}]}`)
		}
	}))
	defer srv.Close()
	search := `{"role":"assistant","content":"","tool_calls":[{"id":"1","type":"function","function":{"name":"caido_search","arguments":"{}"}}]}`
	r := newChat(t, "", search, `{"role":"assistant","content":"Open a project in Caido first."}`, `{"role":"assistant","content":"second answer"}`)
	r.start()
	r.typeKeys("/steps 1\r", "/caido connect "+srv.URL+"\r")
	r.waitFor(t, "it then works at once")
	r.typeKeys("test the connection\r")
	r.waitFor(t, "Open a project in Caido first.")
	r.waitFor(t, "done in")
	r.typeKeys("and now?\r")
	r.waitFor(t, "second answer")
	r.exit(t)
	r.fake.mu.Lock()
	defer r.fake.mu.Unlock()
	var sent []string
	for _, b := range r.fake.bodies {
		j, _ := json.Marshal(b["messages"])
		sent = append(sent, string(j))
	}
	const why = "no project is open in it"
	if len(sent) != 3 || strings.Count(sent[0], why) != 1 || strings.Count(sent[1], why) != 2 || !strings.Contains(sent[1], "out of steps") || strings.Count(sent[2], why) != 2 {
		t.Errorf("the model got %d requests: %s", len(sent), strings.Join(sent, "\n\n"))
	}
}
