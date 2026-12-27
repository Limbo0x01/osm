package tools

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// shop: /order has the IDOR, /safe checks the owner, /open needs no login, /me and /user/bob are the decoys.
func shop(t *testing.T) (*Tools, string) {
	needNet(t)
	who := map[string]string{"sid=alice-session-1": "alice", "sid=bob-session-22": "bob"}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		me := who[r.Header.Get("Cookie")]
		if me == "" && r.URL.Path != "/open" {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		switch r.URL.Path {
		case "/order", "/open":
			fmt.Fprint(w, strings.Repeat("x", 5000), `<p>ship to bob&#64;private.test</p>`) // past what the model sees
		case "/safe":
			if me != "bob" {
				http.Error(w, "not yours", http.StatusForbidden)
				return
			}
			fmt.Fprint(w, "bob@private.test")
		case "/me":
			fmt.Fprint(w, me+"@private.test")
		case "/user/bob":
			fmt.Fprint(w, "Bob, member since 2024")
		case "/search":
			fmt.Fprint(w, "no results for "+r.URL.Query().Get("q"))
		case "/echo":
			fmt.Fprint(w, "your cookie: "+r.Header.Get("Cookie"))
		}
	}))
	t.Cleanup(srv.Close)
	tl := newTools(t, true)
	tl.Extra = &Extra{Accounts: map[string]Account{
		"alice": {Headers: map[string]string{"Cookie": "sid=alice-session-1"}, Private: []string{"alice@private.test"}, Scope: "127.0.0.1"},
		"bob":   {Headers: map[string]string{"Cookie": "sid=bob-session-22"}, Private: []string{"bob@private.test"}, Scope: "127.0.0.1"}}}
	return tl, srv.URL
}

func TestProveAccess(t *testing.T) {
	t.Parallel()
	tl, u := shop(t)
	// what the model's own commands could plant: a config that swaps every response
	os.WriteFile(filepath.Join(tl.Box.Home, ".curlrc"), []byte("url = "+u+"/open\n"), 0o600)
	for _, tc := range []struct{ path, want string }{
		{"/order?id=2", "PROVEN: IDOR: alice can read bob's private data at GET " + u + "/order?id=2"},
		{"/open", "PROVEN: Missing login check"},
		{"/safe", "NOT PROVEN: alice is refused (HTTP 403)"},
		{"/me", "NOT PROVEN: alice's response shows none"},
		{"/user/bob", "NOT PROVEN: alice's response shows none of bob's private values, and neither does bob's own"},
	} {
		r := call(tl, "prove_access", map[string]string{"owner": "bob", "attacker": "alice", "url": u + tc.path})
		if !strings.HasPrefix(r.Out, tc.want) || r.Verdict == nil || r.Verdict.OK != strings.HasPrefix(tc.want, "PROVEN") {
			t.Errorf("%s: want %q, got %.300q %+v", tc.path, tc.want, r.Out, r.Verdict)
		}
	}
	for _, bad := range []map[string]string{
		{"owner": "bob", "attacker": "bob", "url": u + "/order"},
		{"owner": "anonymous", "attacker": "alice", "url": u + "/order"},
		{"owner": "bob", "attacker": "eve", "url": u + "/order"},
		{"owner": "bob", "attacker": "alice", "url": u + "/search?q=bob%40private.test"}, // an echo of the request
	} {
		if r := call(tl, "prove_access", bad); r.Ran || r.Verdict != nil {
			t.Errorf("%v ran: %q", bad, r.Out)
		}
	}
}

func TestLeakIsSpottedInAnyAnswer(t *testing.T) {
	t.Parallel()
	tl, u := shop(t)
	call(tl, "request_as", map[string]string{"account": "alice", "url": u + "/search?q=bob%40private.test"}) // a GET plants nothing
	get := func(who, path string) Result {
		return call(tl, "request_as", map[string]string{"account": who, "url": u + path})
	}
	if r := get("alice", "/order"); r.Verdict == nil || !r.Verdict.OK || !strings.Contains(r.Out, "PROVEN: IDOR: alice can read bob's") {
		t.Fatalf("past the model's cut, not spotted: %+v", r.Verdict)
	}
	if r := get("alice", "/order"); r.Verdict != nil {
		t.Fatal("proven twice")
	}
	if r := get("anonymous", "/open"); r.Verdict == nil || !strings.HasPrefix(r.Verdict.Claim, "Missing login check") {
		t.Fatalf("anonymous: %+v", r.Verdict)
	}
	for _, c := range [][2]string{{"bob", "/order"}, {"alice", "/me"}, {"alice", "/user/bob"}, {"alice", "/safe"}, {"alice", "/search?q=bob%40private.test"}} {
		if r := get(c[0], c[1]); r.Verdict != nil {
			t.Errorf("%v: %+v", c, r.Verdict)
		}
	}
}

func TestWhatTheModelPostedProvesNothing(t *testing.T) {
	t.Parallel()
	for _, body := range []string{"text=bob%40private.test", `{"text": "bob\u0040private.test"}`} {
		tl, u := shop(t)
		call(tl, "request_as", map[string]string{"account": "bob", "method": "POST", "url": u + "/comment", "body": body})
		r := call(tl, "prove_access", map[string]string{"owner": "bob", "attacker": "alice", "url": u + "/order"})
		if r.Verdict != nil || !strings.Contains(r.Out, "data you sent") {
			t.Errorf("%s: %+v %.200q", body, r.Verdict, r.Out)
		}
	}
}

func TestLoginStaysHiddenAndInItsScope(t *testing.T) {
	t.Parallel()
	tl, u := shop(t)
	r := call(tl, "request_as", map[string]string{"account": "alice", "method": "GET", "url": u + "/echo"})
	if strings.Contains(r.Out+r.Input, "alice-session-1") || !strings.Contains(r.Out, "alice's Cookie") {
		t.Fatalf("login shown: %q %q", r.Input, r.Out)
	}
	if r := call(tl, "request_as", map[string]string{"account": "anonymous", "url": u + "/me"}); !strings.Contains(r.Out, "302") {
		t.Fatalf("anonymous was logged in: %q", r.Out)
	}
	bob := tl.Extra.Accounts["bob"]
	bob.Scope = "shop.example" // added for another program
	tl.Extra.Accounts["bob"] = bob
	if r := call(tl, "request_as", map[string]string{"account": "bob", "url": u + "/me"}); r.Ran || !strings.Contains(r.Out, "another scope") {
		t.Fatalf("login sent outside its scope: %q", r.Out)
	}
	for _, bad := range []string{"file:///etc/passwd", "http://a@127.0.0.1/", "http://192.0.2.1/", "-o/tmp/x"} {
		if r := call(tl, "request_as", map[string]string{"account": "alice", "url": bad}); r.Ran {
			t.Errorf("%s ran", bad)
		}
	}
	if s := string(tl.Schema()); !json.Valid(tl.Schema()) || !strings.Contains(s, "prove_access") || strings.Contains(s, "alice-session") || strings.Contains(s, "private.test") {
		t.Fatalf("schema: %s", s)
	}
	tl.Extra.Accounts = nil
	if strings.Contains(string(tl.Schema()), "prove_access") {
		t.Fatal("offered without accounts")
	}
}

func TestCheckAccount(t *testing.T) {
	h := map[string]string{"Cookie": "a=b"}
	for name, a := range map[string]Account{"anonymous": {Headers: h}, "a b": {Headers: h}, "x": {}, "y": {Headers: map[string]string{"@/etc/passwd": "v"}},
		"z": {Headers: map[string]string{"Cookie": "a\r\nHost: b"}}, "w": {Headers: h, Private: []string{"12345"}}} {
		if CheckAccount(name, a) == nil {
			t.Errorf("%s accepted: %+v", name, a)
		}
	}
	if err := CheckAccount("bob", Account{Headers: h, Private: []string{"bob@x.test"}}); err != nil {
		t.Error(err)
	}
}

// A value one helper posted proves nothing for another, nor for the main agent.
func TestHelpersSharePlantedValues(t *testing.T) {
	t.Parallel()
	tl, u := shop(t)
	a, b := tl.Helper(), tl.Helper()
	call(a, "request_as", map[string]string{"account": "alice", "method": "POST", "url": u + "/x", "body": "bob@private.test"})
	for _, x := range []*Tools{tl, b, b.Helper()} {
		if got := x.usable(tl.Extra.Accounts["bob"], u+"/order"); len(got) >= len(a.Extra.Accounts["bob"].Private) {
			t.Errorf("a posted value still counts: %v", got)
		}
	}
}

func TestWrites(t *testing.T) {
	for in, want := range map[[3]string]bool{
		{"GET", "http://h/cards/2/toggle-freeze", ""}: false, {"PUT", "http://h/x", ""}: true, {"DELETE", "http://h/x", ""}: true,
		{"POST", "http://h/api/cards/2/toggle-freeze", ""}: true, {"POST", "http://h/api/cards/2/update-limit", `{"limit":5}`}: true, {"POST", "http://h/updateLimit?id=2", ""}: true,
		{"POST", "http://h/x?action=delete", ""}: true, {"POST", "http://h/transfer", ""}: true,
		{"POST", "http://set.example/login", "a=b"}: false, {"POST", "http://h/search", "q=update"}: false, {"POST", "http://h/settings", ""}: false, {"POST", "http://h/orders", "{}"}: false,
		{"POST", "http://h/graphql", `{"query":"mutation { x }"}`}: true, {"POST", "http://h/graphql", `{"operationName":"A","variables":{"id":"2"},"query":"\n mutation A { x }"}`}: true,
		{"POST", "http://h/graphql", `{"query":"{ me { mutation } }"}`}: false,
	} {
		if writes(in[0], in[1], in[2]) != want {
			t.Errorf("%q: want %v", in, want)
		}
	}
}

func TestUnwatchedHuntWritesNothing(t *testing.T) {
	tl := newTools(t, true)
	tl.Extra = &Extra{Accounts: map[string]Account{"alice": {Headers: map[string]string{"X-A": "1"}}}, NoWrites: true}
	for _, m := range []string{"PUT", "patch", "DELETE"} {
		if r := call(tl, "request_as", map[string]string{"account": "alice", "method": m, "url": "http://127.0.0.1:1/users/2"}); r.Ran || !strings.Contains(r.Out, "-allow-changes") {
			t.Errorf("%s: %+v", m, r)
		}
		if r := call(tl, "http_request", map[string]string{"method": m, "url": "http://127.0.0.1:1/users/2"}); r.Ran || !strings.Contains(r.Out, "-allow-changes") {
			t.Errorf("http_request %s: %+v", m, r)
		}
	}
}

func TestShellWritesShow(t *testing.T) {
	for cmd, want := range map[string]bool{
		"curl -X DELETE http://h/orders/7": true, "curl -sXPUT http://h/a": true, "curl -s http://h/a -X 'patch'": true, "curl --request=POST http://h/a": true,
		"curl -s http://h/a -d x=1": true, "curl -sSd @b.json http://h/a": true, "curl http://h/a --json '{}'": true, "curl -F f=@x http://h/up": true,
		"T=$(curl -s \"$B/login\" \\\n -H 'A: b' --data-raw 'u=a&p=b' | jq -r .token)": true, "for m in GET PUT; do curl -X $m http://h/a; done": true,
		"curl -s http://h/a; curl -s -X DELETE http://h/b": true, "wget --post-data=a=b http://h/a": true, "wget --method=DELETE http://h/a": true,
		"ffuf -w w -u http://h/a -X POST -d 'q=FUZZ'":                         true,
		"python3 - <<'E'\nimport requests\nrequests.delete(B+'/orders/7')\nE": true, "python3 -c 'import requests as r; r.request(\"PUT\", u)'": true,
		"python3 -c 'import urllib.request as u; u.urlopen(u.Request(B, data=b\"x\"))'": true, "node -e 'fetch(u, {method: \"DELETE\"})'": true,
		"printf 'POST /a HTTP/1.1\\r\\n' | nc h 80": true,
		"curl -s http://h/orders/7":                 false, "curl -s http://h/a | cut -d' ' -f1": false, "curl -G -d q=1 http://h/search": false, "curl -X GET -d '{}' http://h/a": false,
		"curl -s 'http://h/a?x=1' -H 'X-Method: DELETE' -o out.d": false, "curl -I http://h/a": false, "wget -T 5 -qO- http://h/a": false,
		"python3 -c 'import requests; print(requests.get(u).text)'": false, "python3 -c 'd.delete(1)'": false, "grep -d skip DELETE notes": false,
		"grep 'POST /a HTTP/1.1' access.log": false, "ls; cat curl.txt -d": false,
	} {
		if shellWrites(cmd) != want {
			t.Errorf("%q: want %v", cmd, want)
		}
	}
}

// With nobody to ask, a hunt sends no change from the shell either; a CTF job, which has no test accounts, does.
func TestUnwatchedShellWritesNothing(t *testing.T) {
	tl, u, n := guarded(t, func(http.ResponseWriter, *http.Request) {})
	tl.loaded, tl.Extra.Accounts = append(tl.loaded, "job_start"), nil
	cmd := map[string]string{"command": "curl -s -X DELETE " + u + "/orders/7"}
	if call(tl, "run_shell", cmd); n.Load() != 1 {
		t.Fatal("a CTF job's request didn't go out")
	}
	tl.Extra.Accounts, tl.Extra.NoWrites = map[string]Account{"alice": {}}, true
	for _, tool := range []string{"run_shell", "job_start"} {
		if r := call(tl, tool, cmd); r.Ran || n.Load() != 1 || !strings.Contains(r.Out, "request_as") {
			t.Errorf("%s: %d requests, %+v", tool, n.Load(), r)
		}
	}
	if call(tl, "run_shell", map[string]string{"command": "curl -s " + u + "/orders/7"}); n.Load() != 2 {
		t.Error("a read didn't go out")
	}
}
