package tools

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"osm/internal/scope"
)

func TestEveryRequestCarriesTheProgramsHeader(t *testing.T) {
	t.Parallel()
	needNet(t)
	var mu sync.Mutex
	missing := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("X-Bug-Bounty") != "it's me" {
			missing++
		}
	}))
	defer srv.Close()
	tl := newTools(t, true)
	tl.Extra = &Extra{Headers: map[string]string{"X-Bug-Bounty": "it's me"}, Accounts: map[string]Account{"bob": {Headers: map[string]string{"Cookie": "sid=12345678"}}}}
	call(tl, "http_request", map[string]string{"method": "GET", "url": srv.URL + "/1"})
	call(tl, "request_as", map[string]string{"method": "GET", "url": srv.URL + "/2", "account": "bob"})
	call(tl, "run_shell", map[string]string{"command": "for i in 1 2; do curl -s " + srv.URL + "/3; done | cat"})
	if missing != 0 {
		t.Errorf("%d requests without it", missing)
	}
}

func TestRateHoldsForRequestsAndCommands(t *testing.T) {
	t.Parallel()
	needNet(t)
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	tl := newTools(t, true)
	tl.Extra = &Extra{Rate: 5, Accounts: map[string]Account{"bob": {Headers: map[string]string{"Cookie": "sid=12345678"}}}}
	start := time.Now()
	call(tl, "request_as", map[string]string{"method": "GET", "url": srv.URL + "/{1-8}", "account": "bob"})
	if d := time.Since(start); d < 1300*time.Millisecond {
		t.Errorf("8 requests at 5 a second took %v", d)
	}
	start = time.Now()
	out := call(tl, "run_shell", map[string]string{"command": "for i in $(seq 12); do curl -s -o /dev/null " + srv.URL + "/ && echo ok; done | grep -c ok"}).Out
	if d := time.Since(start); d < time.Second || out != "12" {
		t.Errorf("12 connections at 5 a second took %v, %s arrived", d, out)
	}
}

// The jail learns names under *.domains from the command, from files it names and from earlier answers, and an excluded
// address stays cut even inside an allowed network.
func TestWildcardNamesReachTheJail(t *testing.T) {
	t.Parallel()
	needNet(t)
	tl := newTools(t, true)
	tl.Scope, _ = scope.Parse("*.acme.test,127.0.0.0/8,!127.0.0.9")
	os.WriteFile(filepath.Join(tl.Box.Dir, "subs.txt"), []byte("from-file.acme.test\nother.test\n"), 0o600)
	tl.see("Location: https://seen.acme.test/ https://seen.evil.test/")
	b := tl.box()
	if got := strings.Join(b.wildNames([]string{"bash", "-c", "httpx -l subs.txt; curl https://typed.acme.test/a"}), " "); got != "typed.acme.test from-file.acme.test seen.acme.test" {
		t.Errorf("names: %s", got)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("hi")) }))
	defer srv.Close()
	port := srv.URL[strings.LastIndex(srv.URL, ":")+1:]
	if out := call(tl, "run_shell", map[string]string{"command": strings.Replace(reach, "ADDR", `("127.0.0.9", `+port+`)`, 1)}).Out; strings.Contains(out, "REACHED") {
		t.Errorf("an excluded address was reached: %s", out)
	}
}

func TestExpiredLoginIsRenewedOnce(t *testing.T) {
	t.Parallel()
	needNet(t)
	var mu sync.Mutex
	good, posts := "sid=new-login-22", 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Cookie") != good || r.URL.Path == "/staff" {
			w.WriteHeader(401)
			return
		}
		if r.Method == "POST" {
			posts++
		}
		w.Write([]byte("hello " + r.Header.Get("Cookie")))
	}))
	defer srv.Close()
	tl := newTools(t, true)
	count := filepath.Join(t.TempDir(), "n")
	tl.Extra = &Extra{Accounts: map[string]Account{"bob": {Headers: map[string]string{"cookie": "sid=old-login-11"},
		Renew: "echo x >> " + count + "; echo 'logging in'; echo 'Cookie: sid=new-login-22'"}}}
	r := call(tl, "request_as", map[string]string{"method": "GET", "url": srv.URL + "/{1-6}", "account": "bob"})
	if strings.Count(r.Out, "bob 200") == 0 || strings.Contains(r.Out, "bob 401") || strings.Contains(r.Out, "new-login") {
		t.Fatalf("%s", r.Out)
	}
	if r := call(tl, "request_as", map[string]string{"method": "POST", "url": srv.URL + "/x", "account": "bob", "body": "a=1"}); !strings.Contains(r.Out, "200 OK") || posts != 1 {
		t.Fatalf("%d posts: %s", posts, r.Out)
	}
	call(tl, "request_as", map[string]string{"method": "GET", "url": srv.URL + "/staff", "account": "bob"}) // refused, not expired
	if b, _ := os.ReadFile(count); string(b) != "x\n" {
		t.Errorf("logged in %d times", strings.Count(string(b), "x"))
	}
}

func TestLoginsFromCaidoAreHidden(t *testing.T) {
	raw := "GET /a?access_token=tok-1 HTTP/1.1\r\nHost: a.test\r\nCookie: sid=c00kie\r\nX-CSRF-Token: csrf-1\r\nauthorization: Basic abc\r\nX-Custom: fine\r\n\r\n{\"password\":\"hunter2\",\"name\":\"bob\"} eyJhbGciOi.eyJzdWIiOi.c2ln"
	s := hideLogins(raw)
	for _, secret := range []string{"tok-1", "c00kie", "csrf-1", "Basic", "hunter2", "eyJ"} {
		if strings.Contains(s, secret) {
			t.Errorf("%s is shown: %s", secret, s)
		}
	}
	if !strings.Contains(s, "X-Custom: fine") || !strings.Contains(s, `"name":"bob"`) {
		t.Errorf("too much is hidden: %s", s)
	}
	if h := LoginHeaders(raw); len(h) != 3 || h["Cookie"] != "sid=c00kie" || h["authorization"] != "Basic abc" {
		t.Errorf("login headers %v", h)
	}
}

// A target that says 429 gets a rest, and a read is tried again; a write isn't.
func TestTooManyRequestsWaits(t *testing.T) {
	needNet(t)
	t.Parallel()
	var mu sync.Mutex
	n, early, until := map[string]int{}, 0, time.Time{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if time.Now().Before(until) {
			early++
		}
		if n[r.Method]++; n[r.Method] == 1 {
			until = time.Now().Add(900 * time.Millisecond)
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(429)
			return
		}
		fmt.Fprint(w, "here it is")
	}))
	defer srv.Close()
	tl := newTools(t, true)
	tl.Extra = &Extra{}
	if out, _ := tl.fetch(context.Background(), Account{}, "GET", srv.URL, ""); !strings.Contains(out, "here it is") {
		t.Errorf("a read wasn't tried again: %s", out)
	}
	if out, _ := tl.fetch(context.Background(), Account{}, "POST", srv.URL, "a=1"); status(out) != "429" {
		t.Errorf("a write was sent twice: %s", out)
	}
	tl.fetch(context.Background(), Account{}, "GET", srv.URL, "")
	mu.Lock()
	n["GET"] = 0
	mu.Unlock()
	call(tl, "http_request", map[string]string{"url": srv.URL})
	tl.fetch(context.Background(), Account{}, "GET", srv.URL, "")
	mu.Lock()
	defer mu.Unlock()
	if early > 0 || n["POST"] != 1 {
		t.Errorf("%d requests came too early, %d writes", early, n["POST"])
	}
}
