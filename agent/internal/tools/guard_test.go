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
