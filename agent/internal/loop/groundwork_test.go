package loop

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"osm/internal/blackboard"
	"osm/internal/scope"
	"osm/internal/tools"
)

// osm finds the leak and asks for nothing that changes something, with a model that never calls a tool.
func TestOsmMakesTheFirstRequests(t *testing.T) {
	r := newRig(t)
	if tools.NetJailWorks() != nil {
		t.Skip("no network jail here")
	}
	var mu sync.Mutex
	var asked []string
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		who := strings.TrimPrefix(q.Header.Get("Cookie"), "sid=")
		mu.Lock()
		asked = append(asked, q.Method+" "+q.URL.Path)
		mu.Unlock()
		switch {
		case q.URL.Path == "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><script src="/app.js"></script></html>`)
		case q.URL.Path == "/app.js":
			fmt.Fprint(w, `fetch("/api/orders"); fetch("/api/orders/" + id); fetch("/api/orders/delete"); fetch("/api/cart/reset")`)
		case who == "":
			w.WriteHeader(401)
		case q.URL.Path == "/api/orders": // each account its own
			fmt.Fprintf(w, `[{"id": %d, "for": "%s@mail.test"}]`, 40+len(who), who)
		case q.URL.Path == "/api/orders/45": // but anybody's by id
			fmt.Fprint(w, `{"id": 45, "for": "alice@mail.test"}`)
		case q.URL.Path == "/api/orders/43":
			fmt.Fprint(w, `{"id": 43, "for": "bob@mail.test"}`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer site.Close()
	acc := func(n string) tools.Account {
		return tools.Account{Headers: map[string]string{"Cookie": "sid=" + n}, Private: []string{n + "@mail.test"}}
	}
	r.eng.Tools.Box.Net = true
	r.eng.Tools.Extra = &tools.Extra{NoWrites: true, Accounts: map[string]tools.Account{"alice": acc("alice"), "bob": acc("bob")}}
	r.eng.Cfg.NoFlagCheck, r.eng.Cfg.Start = true, site.URL
	r.eng.Tools.Scope, _ = scope.Parse("127.0.0.1,shop.test") // on this machine alone osm may guess
	r.eng.Sup.MaxCalls = 1                                    // osm's own requests aren't taken off it
	first := ""
	r.say(t, func(_ context.Context, chat string) string {
		if first == "" {
			first = chat
		}
		return answer("nothing more")
	})
	if _, err := r.eng.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"alice can read bob's private data at GET " + site.URL + "/api/orders/43", "/api/orders/45  alice 200, bob 200, anonymous 401",
		"/api/orders/delete", "/api/cart/reset"} {
		if !strings.Contains(first, want) {
			t.Errorf("the model wasn't told %q:\n%s", want, first)
		}
	}
	proven := 0
	for _, f := range r.state.Findings {
		if f.OK {
			proven++
		}
	}
	if proven != 2 {
		t.Errorf("%d proven, not 2", proven)
	}
	for _, a := range asked {
		if !strings.HasPrefix(a, "GET ") || strings.Contains(a, "delete") || strings.Contains(a, "reset") || strings.Contains(a, "openapi") {
			t.Errorf("sent %s", a)
		}
	}
}

// An agent that takes the model's place gets the same, once.
func TestAnAgentOutsideGetsTheGroundwork(t *testing.T) {
	r := newRig(t)
	if tools.NetJailWorks() != nil {
		t.Skip("no network jail here")
	}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "the shop's start page") }))
	defer site.Close()
	r.eng.Tools.Box.Net = true
	r.eng.Tools.Extra = &tools.Extra{NoWrites: true, Accounts: map[string]tools.Account{"alice": {Headers: map[string]string{"Cookie": "sid=a"}}}}
	if x := r.eng.Ground(context.Background()); x != "" {
		t.Fatal("a job without an address: " + x)
	}
	r.eng.Cfg.Start = site.URL
	if x := r.eng.Ground(context.Background()); !strings.Contains(x, "osm asked for this page") || !strings.Contains(x, "the shop's start page") {
		t.Fatal(x)
	}
	if x := r.eng.Ground(context.Background()); x != "" {
		t.Fatal("twice: " + x)
	}
}

func TestDueAddresses(t *testing.T) {
	x := func(tool, in, out string) blackboard.Exec {
		return blackboard.Exec{Tool: tool, Input: in, Out: out, Ran: true}
	}
	log := []blackboard.Exec{
		x("crawl", "GET http://h/ as alice, and the pages it links to, in a browser", "1 pages opened, 0 more linked. Addresses the app asked for:\n"+
			"http://h/api/basket/7  alice 200\nhttp://h/api/basket/8  alice 200\nhttp://h/api/gone/1  alice 404\n"),
		x("request_as", "GET http://h/openapi.json as all", "http://h/openapi.json  alice 200, anonymous 200\n\n--- as alice: http://h/openapi.json\nHTTP/1.1 200 OK\n\n{}"+
			"\n\n[osm] GET:\n/users/v1\n/users/v1/{username}\n/users/v1/{username}/{day}\n/users/v1/logout"),
		x("request_as", "GET http://h/users/v1 as all", "http://h/users/v1  alice 200, anonymous 401\n\n--- as alice: http://h/users/v1\nHTTP/1.1 200 OK\n\n"+
			`[{"username": "root", "mail": "r@h"}, {"username": "al", "mail": "a@h"}, {"username": "zed", "mail": "z@h"}]`),
	}
	got := due(log, "http://h/", map[string]tools.Account{"alice": {Private: []string{"a@h"}}})
	if want := []string{"http://h/api/basket/7", "http://h/users/v1/al"}; !slices.Equal(got, want) {
		t.Errorf("%q, not %q", got, want)
	}
}
