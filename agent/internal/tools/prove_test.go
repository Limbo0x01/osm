package tools

import (
	"context"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func needBrowser(t *testing.T) {
	t.Helper()
	needNet(t)
	if _, err := Browser(); err != nil {
		t.Skip(err)
	}
}

func TestProveXSS(t *testing.T) {
	t.Parallel()
	needBrowser(t)
	var mu sync.Mutex
	note, leaked, away := "", "", ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/x" { // slower than a page that leaves at once
			time.Sleep(300 * time.Millisecond)
		}
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		q := r.URL.Query().Get("q")
		in := r.Header.Get("Cookie") == "sid=bob-login-1; lang=en" || r.Header.Get("Authorization") == "Bearer alice-login-1"
		switch r.URL.Path {
		case "/raw":
			fmt.Fprint(w, "<h1>", q, "</h1>")
		case "/escaped":
			fmt.Fprint(w, "<h1>", html.EscapeString(q), "</h1>")
		case "/csp":
			w.Header().Set("Content-Security-Policy", "script-src 'none'")
			fmt.Fprint(w, "<h1>", q, "</h1>")
		case "/text":
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			fmt.Fprint(w, q)
		case "/alert":
			fmt.Fprint(w, "<script>alert(1)</script>", q)
		case "/dom": // the server never sees it in the page
			fmt.Fprint(w, "<p id=x></p><script>x.innerHTML=new URLSearchParams(location.search).get('q')</script>")
		case "/gone": // moves on at once, as an app that finds no login in its storage
			fmt.Fprint(w, "<h1>", q, "</h1><script>location='/escaped'</script>")
		case "/frame":
			fmt.Fprint(w, `<iframe srcdoc="`, html.EscapeString(q), `"></iframe>`)
		case "/boxed": // a frame without the site's rights
			fmt.Fprint(w, `<iframe sandbox="allow-scripts" srcdoc="`, html.EscapeString(q), `"></iframe>`)
		case "/strict":
			fmt.Fprint(w, `<script type="module">"use strict";`, q[strings.LastIndex(q, "osm="):strings.LastIndex(q, ">")], `</script>`)
		case "/away":
			http.Redirect(w, r, away, http.StatusFound)
		case "/note":
			if !in {
				w.WriteHeader(401)
			} else if r.Method == "POST" {
				b, _ := io.ReadAll(r.Body)
				v, _ := url.ParseQuery(string(b))
				if len(v.Get("text")) > 90 {
					w.WriteHeader(400)
					return
				}
				note = v.Get("text")
			} else {
				fmt.Fprint(w, "<h1>", note, "</h1>")
			}
		}
	}))
	defer srv.Close()
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		leaked += r.Header.Get("Authorization") + r.Header.Get("Cookie")
	}))
	defer other.Close()
	mu.Lock()
	away = other.URL
	mu.Unlock()
	tl := newTools(t, true)
	tl.AllowChanges = true
	tl.Extra = &Extra{Accounts: map[string]Account{"alice": {Headers: map[string]string{"Authorization": "Bearer alice-login-1"}},
		"bob": {Headers: map[string]string{"Cookie": "sid=bob-login-1; lang=en"}}}}
	call(tl, "load", map[string]string{"name": "proofs"})
	img := url.QueryEscape("<img src=x onerror={{osm}}>")
	var wg sync.WaitGroup
	few := make(chan bool, 3) // a small machine can't start them all at once
	for path, want := range map[string]bool{"/raw": true, "/alert": true, "/dom": true, "/gone": true, "/frame": true, "/strict": true, "/boxed": false, "/escaped": false, "/csp": false, "/text": false, "/away": false} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			few <- true
			defer func() { <-few }()
			r := tl.proveXSS(context.Background(), anonymous, srv.URL+path+"?q="+img, "", "", "", "")
			if r.Verdict == nil || r.Verdict.OK != want || r.Verdict.Reason == "" != want || strings.Contains(r.Verdict.Reason, "browser failed") {
				t.Errorf("%s: %+v\n%s", path, r.Verdict, r.Out)
			}
		}()
	}
	wg.Wait()
	// stored, as bob with cookies; the login stays with its own site
	r := call(tl, "prove_xss", map[string]string{"victim": "bob", "url": srv.URL + "/note", "attacker": "alice", "method": "POST",
		"inject_url": srv.URL + "/note", "body": "text=" + url.QueryEscape("<script>{{osm}}</script><img src="+other.URL+"/p>")})
	if r.Verdict == nil || !r.Verdict.OK || !strings.Contains(r.Out, "still stored") {
		t.Errorf("stored: %s", r.Out)
	}
	r = call(tl, "prove_xss", map[string]string{"victim": "alice", "url": srv.URL + "/note", "attacker": "bob", "method": "POST",
		"inject_url": srv.URL + "/note", "body": "text=" + url.QueryEscape("<script>{{osm}}</script><img src="+other.URL+"/p>")})
	if r.Verdict == nil || !r.Verdict.OK {
		t.Errorf("stored, bearer login: %s", r.Out)
	}
	mu.Lock()
	if strings.Contains(leaked, "alice-login") {
		t.Errorf("a login went to another site: %q", leaked)
	}
	mu.Unlock()
	r = call(tl, "prove_xss", map[string]string{"victim": "bob", "url": srv.URL + "/note", "attacker": "alice", "method": "POST",
		"inject_url": srv.URL + "/note", "body": "text={{osm}}" + strings.Repeat("x", 90)})
	if r.Verdict == nil || r.Verdict.OK || !strings.Contains(r.Out, "got HTTP 400") {
		t.Errorf("a refused store: %s", r.Out)
	}
	tl.AllowChanges = false
	if r := call(tl, "prove_xss", map[string]string{"victim": "bob", "url": srv.URL + "/note", "attacker": "alice", "inject_url": srv.URL + "/note", "body": "text={{osm}}"}); r.Ran {
		t.Error("stored something in a run that may not change anything")
	}
}

func TestProveCallback(t *testing.T) {
	t.Parallel()
	needNet(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		u := r.URL.Query().Get("u")
		if s := string(b); strings.HasPrefix(s, "<") {
			_, s, _ = strings.Cut(s, `SYSTEM "`)
			u, _, _ = strings.Cut(s, `"`)
			if r.Header.Get("Content-Type") != "application/xml" {
				t.Error("XML sent as", r.Header.Get("Content-Type"))
			}
		}
		if r.URL.Path != "/safe" {
			c := http.Client{Timeout: time.Second}
			if resp, err := c.Get(u); err == nil {
				resp.Body.Close()
			}
		}
		fmt.Fprint(w, "you gave ", u) // an echo proves nothing
	}))
	defer srv.Close()
	tl := newTools(t, true)
	tl.Extra = &Extra{}
	call(tl, "load", map[string]string{"name": "proofs"})
	for _, x := range []struct {
		method, path, body string
		want               bool
	}{{"GET", "/fetch?u={{osm}}", "", true}, {"GET", "/safe?u={{osm}}", "", false},
		{"POST", "/xml", `<!DOCTYPE a [<!ENTITY b SYSTEM "{{osm}}">]><a>&b;</a>`, true}} {
		r := call(tl, "prove_callback", map[string]string{"account": anonymous, "method": x.method, "url": srv.URL + x.path, "body": x.body})
		if r.Verdict == nil || r.Verdict.OK != x.want {
			t.Errorf("%s: %s", x.path, r.Out)
		}
	}
	start := time.Now()
	list := srv.URL + "/safe?u={{osm}} /safe?u=%27{{osm}} " + srv.URL + "/safe?u=%3B{{osm}}"
	r := call(tl, "prove_callback", map[string]string{"account": anonymous, "url": list})
	if r.Verdict.OK || strings.Count(r.Out, " got 200\nyou gave ") != 3 || time.Since(start) > callbackWait*3/2 {
		t.Errorf("a list without a call, %s: %s", time.Since(start), r.Out)
	}
	r = call(tl, "prove_callback", map[string]string{"account": anonymous, "url": list + " /fetch?u={{osm}}&b"})
	if want := "with GET " + srv.URL + "/fetch?u={{osm}}&b"; !r.Verdict.OK || !strings.HasSuffix(r.Verdict.Claim, want) {
		t.Errorf("the one that called isn't named: %+v", r.Verdict)
	}
	if r := call(tl, "prove_callback", map[string]string{"account": anonymous, "url": srv.URL + "/fetch?x=a; cat /etc/x&u={{osm}}"}); !strings.Contains(r.Input, ";%20cat%20/etc/x&u=") {
		t.Errorf("one address with spaces: %s", r.Input)
	}
	if r := call(tl, "prove_callback", map[string]string{"account": anonymous, "url": srv.URL + "/fetch?u=http://x"}); r.Ran {
		t.Error("ran without a marker")
	}
	if r := call(tl, "prove_callback", map[string]string{"account": anonymous, "url": "http://{{osm}}.evil.test/"}); r.Ran {
		t.Error("ran outside the scope")
	}
}

func TestProofsAreOfferedForTheirTasks(t *testing.T) {
	for task, want := range map[string]bool{"find XSS on http://a.test": true, "test the import for ssrf": true, "find IDOR on http://a.test": false} {
		tl := newTools(t, true)
		tl.Extra = &Extra{}
		if how := tl.Offer(context.Background(), task); how != "" != want || tl.Loaded("prove_xss") != want || strings.Contains(string(tl.Schema()), `"prove_callback"`) != want {
			t.Errorf("%q: %q", task, how)
		}
	}
}

func TestPlacesForAProofAreListed(t *testing.T) {
	needNet(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/a.js" {
			fmt.Fprint(w, "fetch('/import', {method:'POST', headers:h(),\n body: JSON.stringify({ image_url: u })});fetch('/bio',{body:JSON.stringify({bio:b})});q.get('no')")
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<script src=/a.js></script><script>const p = new URLSearchParams(window.location.search); f(p.get('id')); store.get('no'); fetch('/x').get('no'); g(new URLSearchParams(location.search).get("q")); urlParams.get('tab')</script>`)
	}))
	defer srv.Close()
	for _, on := range []bool{true, false} {
		tl := newTools(t, true)
		tl.Extra = &Extra{}
		if on {
			call(tl, "load", map[string]string{"name": "proofs"})
		}
		tl.Extra.Accounts = map[string]Account{"bob": {Headers: map[string]string{"Cookie": "sid=12345678"}}}
		out := call(tl, "request_as", map[string]string{"account": "bob", "method": "GET", "url": srv.URL + "/"}).Out
		if strings.Contains(out, "address parameters: id, q, tab\n") != on || strings.Contains(out, "as JSON: /import (image_url)") != on || strings.Contains(out, "/bio (") {
			t.Errorf("proofs %v: %s", on, out)
		}
	}
}

func TestLadderURLs(t *testing.T) {
	got := ladderURLs("https://acme.test/search?q=<script>{{osm}}</script>&page=2")
	if len(got) != len(xssLadder)-1 {
		t.Fatalf("ladder = %d urls, want %d (model's shape skipped)", len(got), len(xssLadder)-1)
	}
	for _, u := range got {
		if !strings.Contains(u, "page=2") || strings.Contains(u, "%3Cscript%3E%7B%7Bosm%7D%7D%3C%2Fscript%3E") && strings.Contains(u, "q=%3Cscript") {
			t.Errorf("bad ladder url %s", u)
		}
	}
	// first retry is img onerror, context breaks are present
	if !strings.Contains(got[0], "onerror") {
		t.Errorf("first retry = %s, want img onerror", got[0])
	}
	joined := strings.Join(got, "\n")
	for _, want := range []string{"svg", "details", "ontoggle", "onmouseover"} {
		if !strings.Contains(joined, want) {
			t.Errorf("ladder missing %s", want)
		}
	}
	// dedupe / no marker in a parameter
	if ladderURLs("https://acme.test/search?q=hello") != nil {
		t.Error("no marker: want nil")
	}
	// fragment marker
	frag := ladderURLs("https://acme.test/page#<script>{{osm}}</script>")
	if len(frag) == 0 {
		t.Error("fragment ladder empty")
	}
}
