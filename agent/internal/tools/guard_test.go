package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"osm/internal/scope"
	"time"
)

// guarded: tools with one account on a target, and how many requests it got.
func guarded(t *testing.T, h http.HandlerFunc) (*Tools, string, *atomic.Int32) {
	t.Helper()
	needNet(t)
	n := &atomic.Int32{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { n.Add(1); h(w, r) }))
	t.Cleanup(srv.Close)
	tl := newTools(t, true)
	tl.Scope, _ = scope.Parse("127.0.0.1,192.0.2.1") // with another's server in it osm is as careful as there; an address, because a name would ask the real DNS
	tl.Extra = &Extra{Accounts: map[string]Account{"bob": {Headers: map[string]string{"Cookie": "sid=12345678"}, Private: []string{"bob@private.test"}}}}
	return tl, srv.URL, n
}

func get(tl *Tools, url string) Result {
	return call(tl, "request_as", map[string]string{"account": "bob", "method": "GET", "url": url})
}

func TestStopsOnALockedAccount(t *testing.T) {
	t.Parallel()
	tl, u, n := guarded(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/locked" {
			w.WriteHeader(403)
			fmt.Fprint(w, `{"error":"Your account has been temporarily locked"}`)
		}
	})
	if out := get(tl, u+"/locked").Out; !strings.Contains(out, "STOPPED") || !strings.Contains(out, "as bob") {
		t.Fatal(out)
	}
	was := n.Load()
	for _, r := range []Result{get(tl, u+"/a"), call(tl, "http_request", map[string]string{"url": u}), get(tl, u+"/{1-5}"),
		call(tl, "run_shell", map[string]string{"command": "a=" + strings.TrimPrefix(u, "http://") + "; curl -s -m 2 $a"})} {
		if !strings.Contains(r.Out, "locked") {
			t.Errorf("not told why: %+v", r)
		}
	}
	if n.Load() != was {
		t.Errorf("%d requests after the stop", n.Load()-was)
	}
	if tl.Resume(); !get(tl, u+"/a").Ran {
		t.Error("the user wrote again, yet it stays stopped")
	}
}

// Honest 403s are an access hunt's everyday answers; a block is when what worked is refused too.
func TestStopsWhenBlockedNotWhenRefused(t *testing.T) {
	t.Parallel()
	var blocked atomic.Bool
	tl, u, n := guarded(t, func(w http.ResponseWriter, r *http.Request) {
		if blocked.Load() || r.URL.Path != "/mine" {
			w.WriteHeader(403)
		}
		fmt.Fprint(w, "x")
	})
	get(tl, u+"/mine")
	get(tl, u+"/o/{1-25}")
	if s := tl.Stopped(); len(s) > 0 {
		t.Fatalf("honest refusals stopped it: %v", s)
	}
	blocked.Store(true)
	was := n.Load()
	out := get(tl, u+"/p/{1-30}").Out
	if !strings.Contains(out, "STOPPED") || !strings.Contains(out, "/mine, which worked before") || !strings.Contains(out, "were not requested") {
		t.Errorf("blocked: %s", out)
	}
	if sent := n.Load() - was; sent > 20 {
		t.Errorf("%d requests into the block", sent)
	}
}

func TestStopsWhenTheTargetKeepsSaying429(t *testing.T) {
	t.Parallel()
	tl, u, n := guarded(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "0")
		w.WriteHeader(429)
	})
	if out := get(tl, u+"/{1-20}").Out; !strings.Contains(out, "too many requests") || n.Load() > 12 {
		t.Errorf("%d requests: %s", n.Load(), out)
	}
	if tl.slow == 0 || tl.box().Rate == 0 {
		t.Error("it didn't slow down")
	}
}

func TestStopsLoginsBeforeALockout(t *testing.T) {
	t.Parallel()
	tl, u, n := guarded(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401) })
	login := func(user string, i int) Result {
		b, _ := json.Marshal(map[string]any{"username": user, "password": fmt.Sprint("guess", i)})
		return call(tl, "http_request", map[string]string{"method": "POST", "url": u + "/api/login", "body": string(b)})
	}
	for i := range 6 {
		login("admin", i)
	}
	if n.Load() != badLogins {
		t.Errorf("%d logins went out as admin", n.Load())
	}
	if !login("' OR 1=1--", 0).Ran || !get(tl, u+"/x").Ran {
		t.Error("another name, or another address, is still fine")
	}
}

// On the user's own machine, in a task without accounts, there is nobody to lock out.
func TestALabMayTryLogins(t *testing.T) {
	t.Parallel()
	tl, u, n := guarded(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401) })
	tl.Extra.Lab = true
	call(tl, "run_shell", map[string]string{"command": "for p in a b c d e f; do curl -s -d \"username=admin&password=$p\" " + u + "/login; done"})
	call(tl, "http_request", map[string]string{"method": "POST", "url": u + "/login", "body": "username=admin&password=g"})
	if n.Load() != 7 {
		t.Errorf("%d logins, want 7", n.Load())
	}
}

// And what it creates there hurts nobody; what empties or deletes still waits for somebody to ask.
func TestALabMayCreate(t *testing.T) {
	t.Parallel()
	tl, u, n := guarded(t, func(w http.ResponseWriter, r *http.Request) {})
	send := func() (sent int32) {
		before := n.Load()
		for _, p := range []string{"/create_post", "/posts/create", "/createdb", "/create-tables", "/posts/delete/1?from=/create"} {
			call(tl, "http_request", map[string]string{"method": "POST", "url": u + p, "body": "a=1"})
			call(tl, "run_shell", map[string]string{"command": "curl -s -d a=1 " + u + p})
		}
		return n.Load() - before
	}
	if got := send(); got != 0 {
		t.Errorf("outside a lab %d were sent", got)
	}
	tl.Extra.Lab = true
	if got := send(); got != 4 {
		t.Errorf("in a lab %d were sent, want 4", got)
	}
}

// A program may want testing of an application to end at its first bug: also after the user wrote again, and next time.
func TestOneBugEndsTheApplication(t *testing.T) {
	t.Parallel()
	tl, u, n := guarded(t, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "bob@private.test") })
	saved := ""
	tl.Extra.OneBug, tl.Extra.OnDone = true, func(host, _ string) { saved = host }
	tl.Extra.Accounts["eve"] = Account{Headers: map[string]string{"Cookie": "sid=87654321"}}
	r := call(tl, "request_as", map[string]string{"account": "eve", "method": "GET", "url": u + "/o/{1-30}"})
	if !strings.Contains(r.Out, "PROVEN") || !strings.Contains(r.Out, "STOPPED") || saved != strings.TrimPrefix(u, "http://") {
		t.Fatalf("saved %q: %s", saved, r.Out)
	}
	if n.Load() > 5 {
		t.Errorf("%d requests, of a range of 30", n.Load())
	}
	was := n.Load()
	tl.Resume()
	next := &Tools{Box: tl.Box, Scope: tl.Scope, Extra: &Extra{OneBug: true, Done: tl.Extra.Done, Accounts: tl.Extra.Accounts}}
	for _, x := range []*Tools{tl, next} {
		if get(x, u+"/a"); n.Load() != was {
			t.Error("it went on testing")
		}
	}
	next = &Tools{Extra: next.Extra}
	if next.Scope, _ = scope.Parse("other.test"); len(next.Stopped()) > 0 {
		t.Error("another target is stopped too")
	}
}

// A read-only hunt needs no account, and nothing it does can submit a form.
func TestLookOnlyReads(t *testing.T) {
	t.Parallel()
	tl, u, n := guarded(t, func(http.ResponseWriter, *http.Request) {})
	tl.Plan, tl.Extra = true, &Extra{Look: true}
	ask := func(tool, method, path string) Result {
		return call(tl, tool, map[string]string{"account": "anonymous", "method": method, "url": u + path})
	}
	ask("request_as", "POST", "/lead")
	ask("http_request", "POST", "/lead")
	ask("request_as", "GET", "/delete/1")
	ask("request_as", "GET", "/o/{1-3}") // walking through strangers' records
	call(tl, "run_shell", map[string]string{"command": "curl -X POST " + u})
	call(tl, "run_shell", map[string]string{"command": "curl -s " + u + "/o/[1-3]"})
	if n.Load() != 0 {
		t.Errorf("%d requests that may change something or walk through ids", n.Load())
	}
	if !ask("request_as", "GET", "/a").Ran || !ask("http_request", "GET", "/o/[1-3]").Ran || !ask("http_request", "GET", "/o/{1,2}").Ran || n.Load() != 3 {
		t.Errorf("reads don't work: %d requests", n.Load())
	}
}

// A look finds an open staff list without downloading it.
func TestLookAsksForNoWholeList(t *testing.T) {
	t.Parallel()
	gets := atomic.Int32{}
	tl, u, _ := guarded(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "HEAD" {
			gets.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != "/api/users/all" {
			w.WriteHeader(404)
		}
		fmt.Fprint(w, `[{"email":"stranger@private.test"}]`)
	})
	tl.Plan, tl.Extra = true, &Extra{Look: true, Guess: true}
	out := call(tl, "request_as", map[string]string{"account": "anonymous", "method": "GET", "url": u + "/api/{common}"}).Out
	if gets.Load() != 0 || !strings.Contains(out, "/api/users/all  anonymous 200") || !strings.Contains(out, "only headers") || strings.Contains(out, "stranger@") {
		t.Errorf("%d GETs\n%s", gets.Load(), out)
	}
}

func TestNames(t *testing.T) {
	for text, want := range map[string]bool{
		"curl https://A.test/x": true, "a.test:443": true, "http://a.test": true, "http://a.test:80/": true,
		"http://api.a.test/": false, "http://a.test.evil/": false, "http://a.test:8080/": false, "xa.test a.test/": true, "": false,
	} {
		if names(text, "a.test") != want {
			t.Errorf("%q: not %v", text, want)
		}
	}
}

func TestDrasticAddressesAsk(t *testing.T) {
	tl := &Tools{}
	for url, want := range map[string]bool{
		"http://a.test/createdb": true, "http://a.test/admin/reset?all=1": true, "http://a.test/api/users/7/delete": true, "http://a.test/logout": true,
		"http://a.test/db-reset": true, "http://a.test/a.php?action=delete&id=1": true, "http://a.test/a?x=1&delete=7": true, "http://a.test/cache/flush": true,
		"http://a.test/o?created_after=1": false, "http://a.test/how-to-reset-it": false, "http://a.test/o?sort=created": false,
		"http://a.test/": false, "http://a.test/orders/7": false, "http://a.test/search?q=/delete": false, "http://drop.test/a": false, "http://a.test/backdrop": false,
	} {
		if Drastic("request_as", "GET "+url+" as bob") != want || tl.ReadOnly("http_request", "curl -s -i -m 20 -X GET "+url) == want {
			t.Errorf("%s: not %v", url, want)
		}
	}
}

func TestDrasticScriptsAsk(t *testing.T) {
	for cmd, want := range map[string]bool{
		"curl -s http://a.test/createdb": true, `B=http://a.test; curl "$B/api/reset"`: true, "curl ${B}/users/delete_all": true,
		"python3 -c 'import requests; requests.get(B + \"/createdb\")'": true,
		"curl http://a.test/orders":                                     false, "rm -r /tmp/remove-me": false, `curl "$B/orders/7?sort=created"`: false,
	} {
		if Drastic("run_shell", cmd) != want {
			t.Errorf("%s: not %v", cmd, want)
		}
	}
}

func TestPasswordGuessingAsks(t *testing.T) {
	for cmd, want := range map[string]bool{
		"hydra -l admin -P w.txt a.test http-post-form '/login:u=^USER^'":                                             true,
		"for p in a b c; do curl -s http://a.test/login -d \"user=admin&password=$p\"; done":                          true,
		"python3 - <<'E'\nimport requests\nfor u, p in L:\n  requests.post(B+'/api/signin', json={'password': p})\nE": true,
		"ffuf -w w.txt -u http://a.test/login -d 'password=FUZZ'":                                                     true,
		"curl http://a.test/login -d 'user=bob&password=x'":                                                           false, "for i in 1 2; do curl http://a.test/orders/$i; done": false,
		"for p in $(cat w); do echo $p | sha1sum; done # login password": false, "which hydra ffuf": false, "ffuf -w w.txt -u http://a.test/FUZZ": false,
	} {
		if Guesses("run_shell", cmd) != want {
			t.Errorf("%s: not %v", cmd, want)
		}
	}
	tl, u, n := guarded(t, func(http.ResponseWriter, *http.Request) {})
	cmd := map[string]string{"command": "for p in a b; do curl -s -d password=$p " + u + "/login; done"}
	if call(tl, "run_shell", cmd); n.Load() != 0 {
		t.Error("it ran with nobody to ask")
	}
	tl.Ask = func(context.Context, string, string) bool { return true }
	if call(tl, "run_shell", cmd); n.Load() != 2 {
		t.Errorf("%d logins, want the 2 the user allowed", n.Load())
	}
}

// osm can't see a script's requests: it asks the target itself, and ends the script when it was shut out.
func TestEndsAScriptThatGetsBlocked(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		tool string
		code int
		says string
	}{{"run_shell", 403, "STOPPED"}, {"run_shell", 429, "goes slower"}, {"run_shell", 200, ""}, {"job_start", 403, "shut osm out"}} {
		t.Run(fmt.Sprint(c.tool, c.code), func(t *testing.T) {
			t.Parallel()
			var scripts atomic.Int32
			tl, u, _ := guarded(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/scan" {
					scripts.Add(1)
				}
				if scripts.Load() > 0 && (c.code != 200 || r.URL.Path == "/scan") { // 200: only the script's own address is refused
					w.WriteHeader(max(c.code, 403))
				}
			})
			tl.Box.Spill = t.TempDir()
			tl.loaded = append(tl.loaded, "job_start", "job_check")
			get(tl, u+"/mine")
			start := time.Now()
			r := call(tl, c.tool, map[string]string{"command": "for i in $(seq 35); do curl -s " + u + "/scan; sleep 0.2; done; echo whole"})
			if c.tool == "job_start" {
				select {
				case <-tl.job(1).done:
				case <-time.After(9 * time.Second):
				}
				r = tl.jobCheck(context.Background(), 1, 0)
			}
			if ended := !strings.Contains(r.Out, "whole"); ended != (c.says != "") || !strings.Contains(r.Out, c.says) || ended && time.Since(start) > 7*time.Second {
				t.Errorf("after %s: %s", time.Since(start), r.Out)
			}
			if got := len(tl.Stopped()) > 0; got != (c.code == 403) {
				t.Errorf("stopped: %v", tl.Stopped())
			}
		})
	}
}

// An address inside a request's data may be one that only the target can reach: osm's own knocking there proves nothing.
func TestAnAddressThatNeverAnsweredIsNotABlock(t *testing.T) {
	t.Parallel()
	tl, u, _ := guarded(t, func(http.ResponseWriter, *http.Request) {})
	answered := map[string]bool{}
	for range refusals + 1 {
		if why := tl.shutOut(context.Background(), "127.0.0.1:1", "http://127.0.0.1:1/", answered); why != "" {
			t.Fatal(why)
		}
	}
	if s := tl.Stopped(); len(s) > 0 {
		t.Errorf("stopped: %v", s)
	}
	if get(tl, u+"/"); tl.stopped(u) {
		t.Error("the app itself is stopped")
	}
}

// A start page that was refused from the beginning says nothing about the rest of the server, however often osm asks. 429 always counts.
func TestAStartPageThatNeverWorkedIsNoBlock(t *testing.T) {
	t.Parallel()
	for code, want := range map[int]bool{403: false, 503: false, 429: true} {
		tl, u, _ := guarded(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(code) })
		stopped, answered := false, map[string]bool{}
		for range refusals + 1 {
			stopped = stopped || tl.shutOut(context.Background(), hostKey(u), u+"/", answered) != "" || len(tl.Stopped()) > 0
		}
		if stopped != want {
			t.Errorf("%d: stopped %v: %v", code, stopped, tl.Stopped())
		}
	}
}

// A server on this machine that ends has ended: a script's own listener, say. Nobody shut osm out.
func TestAServerHereThatEndsIsNoBlock(t *testing.T) {
	t.Parallel()
	tl, u, _ := guarded(t, func(http.ResponseWriter, *http.Request) {})
	own := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	key, answered := strings.TrimPrefix(own.URL, "http://"), map[string]bool{}
	for range 2 { // while it runs, and after
		if why := tl.shutOut(context.Background(), key, own.URL+"/", answered); why != "" {
			t.Error(why)
		}
		own.Close()
	}
	if !answered[key] {
		t.Error("it never answered")
	}
	for range refusals + 1 {
		get(tl, own.URL+"/")
	}
	if get(tl, u+"/"); len(tl.Stopped()) > 0 {
		t.Errorf("stopped: %v", tl.Stopped())
	}
	for host, want := range map[string]bool{"127.0.0.1:4455": false, "localhost:80": false, "[::1]:8080": false, "192.0.2.1:80": true, "shop.test": true} {
		if blockLike(host, "") != want || !blockLike(host, "403") {
			t.Errorf("%s: not %v", host, want)
		}
	}
}

func TestDrasticAddressesDontRunUnasked(t *testing.T) {
	t.Parallel()
	tl, u, n := guarded(t, func(http.ResponseWriter, *http.Request) {})
	if get(tl, u+"/createdb"); n.Load() != 0 {
		t.Error("it went out with nobody to ask")
	}
	call(tl, "request_as", map[string]string{"account": "all", "url": u + "/createdb"})
	tl.AllowChanges = true // a harmless field put back, not this
	get(tl, u+"/createdb")
	tl.Ask = func(context.Context, string, string) bool { return true }
	if !get(tl, u+"/createdb").Ran || n.Load() != 1 {
		t.Errorf("%d requests, want the one the user allowed", n.Load())
	}
}
