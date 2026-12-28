package tools

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"osm/internal/scope"
)

// One call asks as everyone over a range of ids: who got what, whose it is, and each leak proven once.
func TestSweep(t *testing.T) {
	t.Parallel()
	needNet(t)
	who := map[string]string{"sid=alice-session-1": "alice", "sid=bob-session-22": "bob"}
	var mu sync.Mutex
	hits, scripts := 0, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		me := who[r.Header.Get("Cookie")]
		mu.Lock()
		defer mu.Unlock()
		hits++
		w.Header().Set("X-Frame-Options", "DENY")
		switch owner := map[string]string{"3": "alice", "4": "bob"}[r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]]; {
		case r.URL.Path == "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<script src="/static/app.js"></script><script src="http://cdn.test/api/v1/evil.js"></script>`)
		case r.URL.Path == "/static/app.js":
			scripts++
			fmt.Fprint(w, strings.Repeat("a();", 400000), `p="shop/",q="api/orders/<id>/pdf?part="+n,i="data:image/png;base64,AAz/v8/3pS7/1/2Q==",r="text/plain"`) // past 1 MiB
		case me == "":
			http.Error(w, "login", 401)
		case strings.HasPrefix(r.URL.Path, "/mine/"): // the id is ignored
			fmt.Fprint(w, me+"@private.test")
		case strings.HasPrefix(r.URL.Path, "/safe/") && owner != me:
			http.Error(w, "no", 403)
		case owner != "":
			fmt.Fprint(w, owner+"@private.test")
		case strings.HasSuffix(r.URL.Path, "/9"):
			http.NotFound(w, r)
		default:
			fmt.Fprint(w, "a stranger's")
		}
	}))
	t.Cleanup(srv.Close)
	tl := newTools(t, true)
	tl.Extra = &Extra{Accounts: map[string]Account{
		"alice": {Headers: map[string]string{"Cookie": "sid=alice-session-1"}, Private: []string{"alice@private.test"}},
		"bob":   {Headers: map[string]string{"Cookie": "sid=bob-session-22"}, Private: []string{"bob@private.test"}}}}
	get := func(tl *Tools, who, path string) Result {
		return call(tl, "request_as", map[string]string{"account": who, "url": srv.URL + path})
	}

	r := get(tl, "all", "/orders/{2-4}")
	for _, want := range []string{srv.URL + "/orders/2  alice 200, bob 200, anonymous 401; bob gets the same as alice\n",
		"/orders/4  alice 200, bob 200, anonymous 401; alice sees bob's private data; bob gets the same as alice; bob sees bob's private data",
		"PROVEN: IDOR: bob can read alice's private data at GET " + srv.URL + "/orders/3", "PROVEN: IDOR: alice can read bob's private data at GET " + srv.URL + "/orders/4", "a stranger's"} {
		if !strings.Contains(r.Out, want) {
			t.Errorf("no %q in\n%s", want, r.Out)
		}
	}
	if len(r.Also) != 2 || !r.Also[0].OK || strings.Contains(r.Out, "X-Frame-Options") || strings.Contains(r.Out, "alice-session") {
		t.Errorf("%d proofs\n%s", len(r.Also), r.Out)
	}
	if r := get(tl, "all", "/safe/{3-4}"); len(r.Also) != 0 || !strings.Contains(r.Out, "/safe/4  alice 403, bob 200, anonymous 401; bob sees bob's private data") {
		t.Errorf("a working check: %+v\n%s", r.Also, r.Out)
	}
	if r := get(tl, "alice", "/orders/{8-9}"); !strings.Contains(r.Out, "/orders/9  alice 404\n") {
		t.Errorf("one account over a range:\n%s", r.Out)
	}
	if r := get(tl, "all", "/orders/{9-9}"); !strings.HasPrefix(r.Out, srv.URL+"/orders/9  alice 404, bob 404, anonymous 401\n") {
		t.Errorf("one missing id:\n%s", r.Out)
	}
	if r := call(tl, "prove_access", map[string]string{"owner": "bob", "attacker": "alice", "url": srv.URL + "/orders/4"}); r.Ran || !strings.Contains(r.Out, "already proven") {
		t.Errorf("proven again: %s", r.Out)
	}
	if r := get(tl, "all", "/none/9/{5-8}"); !strings.HasPrefix(r.Out, srv.URL+"/none/9/{5-8}  alice 200, bob 200, anonymous 401; "+SameForAll) {
		t.Errorf("%s", r.Out)
	}
	if r := get(tl, "all", "/mine/{1-20}"); len(r.Also) != 0 || !strings.HasPrefix(r.Out, srv.URL+"/mine/{1-20}  alice 200, bob 200, anonymous 401; "+SameForAll+"; alice sees alice's") {
		t.Errorf("one answer for every id isn't one line:\n%s", r.Out)
	}
	if r := get(tl, "bob", "/mine/{3-9}"); r.Ran || !strings.Contains(r.Out, "you asked for exactly these as bob before") {
		t.Errorf("asked again: %s", r.Out)
	}
	call(tl, "request_as", map[string]string{"account": "bob", "method": "POST", "url": srv.URL + "/x/1", "body": "a=1"})
	if r := get(tl, "bob", "/mine/{3-9}"); !r.Ran {
		t.Errorf("not asked again after a change: %s", r.Out)
	}
	count := func() int { mu.Lock(); defer mu.Unlock(); return hits }
	before := count()
	for _, bad := range []map[string]string{{"account": "all", "url": srv.URL + "/orders/{1-31}"}, {"account": "all", "url": srv.URL + "/orders/{5-1}"},
		{"account": "all", "method": "POST", "url": srv.URL + "/orders/1"}, {"account": "all", "url": "http://192.0.2.{1-3}/"}} {
		if r := call(tl, "request_as", bad); r.Ran {
			t.Errorf("%v ran", bad)
		}
	}
	tl.Ask = func(context.Context, string, string) bool { return false }
	if r := get(tl, "all", "/orders/{1-9}"); r.Ran || count() != before {
		t.Error("sent without the user's yes")
	}
	tl.Ask = nil

	if r := get(tl, "anonymous", "/x/{5-8}"); !strings.HasPrefix(r.Out, srv.URL+"/x/{5-8}  anonymous 401\n\n") {
		t.Errorf("missing ids aren't one line:\n%s", r.Out)
	}
	helper := tl.Helper()
	for i, x := range []struct {
		tl   *Tools
		want bool
	}{{tl, true}, {tl, false}, {helper, true}} {
		if got := strings.Contains(get(x.tl, "all", "/").Out, "/static/app.js:\napi/orders/<id>/pdf\n(if an address gives 404, put one of these in front of it: shop/)\n(query parameters there: part)"); got != x.want {
			t.Errorf("%d: addresses listed: %v", i, got)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if scripts != 1 {
		t.Errorf("the script was fetched %d times", scripts)
	}
}

func TestGrepIsFastInTheJail(t *testing.T) {
	t.Parallel()
	tl := newTools(t, false)
	start := time.Now()
	r := call(tl, "run_shell", map[string]string{"command": `head -c 1500000 /dev/zero | tr '\0' 'a' > big; echo é-word >> big; grep -oE '.{0,200}word.{0,200}' big; echo "$LC_ALL."`})
	if !strings.HasSuffix(strings.TrimSpace(r.Out), "é-word\n.") || time.Since(start) > 8*time.Second {
		t.Fatalf("%v: %q", time.Since(start), r.Out)
	}
}

func TestSpecIsListed(t *testing.T) {
	doc := `{"openapi":"3.1.0","info":{"title":"x"},"paths":{"/orders/{id}":{"parameters":[{"name":"id","in":"path"}],"get":{"parameters":[{"name":"full","in":"query"},{"name":"lang","in":"query"}]},"delete":{}},"/me":{"summary":"who","get":{}}}}`
	want := "GET:\n/me\n/orders/{id}?full=&lang=\nThese change something:\nDELETE /orders/{id}"
	if got, _ := spec("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n" + doc); !strings.HasSuffix(got, want) {
		t.Errorf("%q", got)
	}
	for _, other := range []string{"", "HTTP/1.1 200 OK\r\n\r\n{\"paths\":{\"/a\":{\"get\":{}}}}", "HTTP/1.1 200 OK\r\n\r\n[1]", "HTTP/1.1 200 OK\r\n\r\n<html>openapi"} {
		if got, _ := spec(other); got != "" {
			t.Errorf("%q: %q", other, got)
		}
	}
}

func TestCommonAddresses(t *testing.T) {
	needNet(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/management/users":
			fmt.Fprint(w, "bob@private.test")
		case "/api/logs":
			w.WriteHeader(403)
		default:
			fmt.Fprint(w, "<app>") // a page for any address
		}
	}))
	defer srv.Close()
	tl, _ := shop(t)
	r := tl.Call(context.Background(), "request_as", `{"account":"alice","method":"GET","url":"`+srv.URL+`/api/{common}"}`)
	if !strings.Contains(r.Out, "PROVEN: ") || !strings.Contains(r.Out, "/api/management/users  alice 200") || !strings.Contains(r.Out, "/api/logs  alice 403") ||
		strings.Contains(r.Out, "/api/accounts  ") || !strings.Contains(r.Out, "other common addresses: nothing there)") {
		t.Fatal(r.Out)
	}

	// a program's app is in scope too: only with the user's word
	tl, _ = shop(t)
	tl.Scope, _ = scope.Parse("127.0.0.1,shop.test")
	ask := func() string {
		return tl.Call(context.Background(), "request_as", `{"account":"alice","method":"GET","url":"`+srv.URL+`/api/{common}"}`).Out
	}
	if out := ask(); !strings.Contains(out, "/rules guess") || strings.Contains(out, "PROVEN") || strings.Contains(strings.Join(tl.accountSchemas(), ""), Common) {
		t.Fatal("guessed without the user's word: " + out)
	}
	tl.Extra.Guess = true
	if out := ask(); !strings.Contains(out, "PROVEN: ") || !strings.Contains(strings.Join(tl.accountSchemas(), ""), Common) {
		t.Fatal(out)
	}
}

func TestEmptyRangesEndTheWalk(t *testing.T) {
	needNet(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/u/500" {
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	tl, _ := shop(t)
	ask := func(ids string) string {
		return tl.Call(context.Background(), "request_as", `{"account":"alice","method":"GET","url":"`+srv.URL+`/u/`+ids+`"}`).Out
	}
	ask("{1-3}")
	ask("{4-6}")
	if out := ask("{7-9}"); !strings.Contains(out, "found nothing") {
		t.Errorf("a third empty range in a row: %q", out)
	}
	if out := ask("{499-501}"); !strings.Contains(out, "/u/500  alice 200") {
		t.Errorf("ids elsewhere: %q", out)
	}
	if out := ask("7/{common}"); !strings.Contains(out, "not under one object") {
		t.Errorf("guesses under an object: %q", out)
	}
}

func TestAListOfAddresses(t *testing.T) {
	t.Parallel()
	tl, base := shop(t)
	get := func(tl *Tools, who, list string) Result {
		return call(tl, "request_as", map[string]string{"account": who, "url": base + list})
	}
	r := get(tl, "all", "/order /safe\n/me  /user/bob /me")
	for _, want := range []string{base + "/order  alice 200, bob 200, anonymous 302; alice sees bob's private data; bob gets the same as alice", base + "/safe  alice 403, bob 200, anonymous 302",
		base + "/me  alice 200, bob 200", "--- as alice: " + base + "/user/bob\nBob, member since 2024", "PROVEN: "} {
		if !strings.Contains(r.Out, want) {
			t.Errorf("lacks %q", want)
		}
	}
	table, _, _ := strings.Cut(r.Out, "[osm] checked")
	if len(r.Also) != 1 || strings.Count(table, base+"/me  ") != 1 || strings.Contains(table, "HTTP/1.1") {
		t.Errorf("%d proofs:\n%s", len(r.Also), r.Out)
	}
	for url, why := range map[string]string{"/me http://192.0.2.7/x": "not an allowed target", "/me /createdb": "changes or deletes", "/me /u/{1-3}": "without a range",
		manyPaths(41): "up to 40"} {
		if r := get(tl, "all", url); r.Ran || !strings.Contains(r.Out, why) {
			t.Errorf("%.40s: %.300s", url, r.Out)
		}
	}
	tl.Extra.Accounts, tl.Extra.Look = nil, true
	if r := get(tl, "anonymous", "/user/1 /user/2"); r.Ran || !strings.Contains(r.Out, "never walks through ids") {
		t.Errorf("a stranger walks through ids: %s", r.Out)
	}
}

func manyPaths(n int) (s string) {
	for i := range n {
		s += fmt.Sprintf("/p%d ", i)
	}
	return s
}
