package tools

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCrawl(t *testing.T) {
	t.Parallel()
	needBrowser(t)
	var mu sync.Mutex
	var got []string
	var at []time.Time
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got, at = append(got, r.Method+" "+r.URL.RequestURI()+" "+r.Header.Get("X-Program")), append(at, time.Now())
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/": // the login is only in the browser's storage, and the menu only in the script
			fmt.Fprint(w, `<body><script>
				if (!localStorage.getItem('auth_token')) location = '/login';
				else import('/chunk.js')</script>`)
		case "/chunk.js":
			w.Header().Set("Content-Type", "text/javascript")
			fmt.Fprint(w, `const t = localStorage.getItem('auth_token'), id = 40 + 2;
				fetch('/api/orders/' + id, {headers: {Authorization: 'Bearer ' + t}});
				fetch('/api/visits', {method: 'POST', body: 'page=home'});
				navigator.sendBeacon('/api/beacon', 'x');
				try { new Worker('/worker.js') } catch (e) {}
				const later = '/api/v2/hidden/list';
				document.body.innerHTML += '<a href="/item/1">One</a><a href="/item/2">Two</a><a href="/db/createdb">Setup</a>' +
					'<a href="/item/1/x">Delete</a><a href="/described">Harmless</a><a href="https://elsewhere.test/">Out</a><img src="/big.png">' +
					'<form method="post" action="/transfer"><input name="to"><input name="amount"></form>'`)
		case "/worker.js": // osm reads it, and no browser runs it
			w.Header().Set("Content-Type", "text/javascript")
			fmt.Fprint(w, `fetch('/api/by-the-thread')`)
		case "/api/orders/42":
			if r.Header.Get("Authorization") != "Bearer bob-login-1" {
				w.WriteHeader(401)
			}
		case "/item/1":
			fmt.Fprint(w, `<a href="/last">Last</a>`)
		}
	}))
	defer srv.Close()
	tl := newTools(t, true)
	tl.Extra = &Extra{Rate: 20, Headers: map[string]string{"X-Program": "me"},
		Accounts: map[string]Account{"bob": {Headers: map[string]string{"Authorization": "Bearer bob-login-1"}}}}
	tl.learnActs([]string{"/described"})
	r := call(tl, "crawl", map[string]string{"account": "bob", "url": srv.URL + "/"})
	for _, want := range []string{srv.URL + "/api/orders/42  bob 200\n", srv.URL + "/item/1  bob 200\n", srv.URL + "/last  bob 200\n", "/api/v2/hidden/list",
		"\n/api/orders/{id}  GET\n/api/visits  POST", "POST " + srv.URL + "/transfer [to amount]", "POST " + srv.URL + "/api/visits page=home", "GET " + srv.URL + "/db/createdb link: Setup",
		"GET " + srv.URL + "/item/1/x link: Delete", "GET " + srv.URL + "/described link: Harmless"} {
		if !strings.Contains(r.Out, want) {
			t.Errorf("no %q in\n%s", want, r.Out)
		}
	}
	if strings.Contains(r.Out, "bob-login") {
		t.Errorf("the login is shown:\n%s", r.Out)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, g := range got {
		if !strings.HasPrefix(g, "GET ") || !strings.HasSuffix(g, " me") {
			t.Errorf("sent %q", g)
		}
		for _, no := range []string{"createdb", "/item/2", "/item/1/x", "described", "big.png", "thread", "login"} {
			if strings.Contains(g, no) {
				t.Errorf("sent %q", g)
			}
		}
	}
	if d := at[len(at)-1].Sub(at[0]); d < time.Duration(len(at)-2)*45*time.Millisecond {
		t.Errorf("%d requests in %v at 20 a second", len(at), d)
	}
}

func TestCrawlEndsWhenTheTargetSaysSo(t *testing.T) {
	t.Parallel()
	needBrowser(t)
	var mu sync.Mutex
	var after []string
	limited := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/a" {
			w.WriteHeader(429)
			limited = true
		} else if limited {
			after = append(after, r.URL.Path)
		}
		fmt.Fprint(w, `<a href=/a>a</a><a href=/b>b</a><a href=/c>c</a>`)
	}))
	defer srv.Close()
	tl := newTools(t, true)
	tl.Extra = &Extra{Look: true}
	r := call(tl, "crawl", map[string]string{"account": anonymous, "url": srv.URL + "/"})
	mu.Lock()
	defer mu.Unlock()
	if len(after) > 0 || !strings.Contains(r.Out, "answered HTTP 429") || tl.slow == 0 {
		t.Errorf("%q after a 429, slow %v:\n%s", after, tl.slow, r.Out)
	}
}

func TestDescribedChangesAsk(t *testing.T) {
	doc := "HTTP/1.1 200 OK\n\n" + `{"openapi": "3.0", "paths": {
		"/setup": {"get": {"summary": "Creates and populates the database"}},
		"/x/{id}/go": {"get": {"operationId": "api.main.reset_all"}},
		"/orders": {"get": {"summary": "Get created orders", "operationId": "createdOrders"}},
		"/": {"get": {"summary": "Reset"}}}}`
	text, acts := spec(doc)
	slices.Sort(acts)
	if !slices.Equal(acts, []string{"/setup", "/x/{id}/go"}) || !strings.Contains(text, "GET /setup") {
		t.Fatalf("%q\n%s", acts, text)
	}
	tl := newTools(t, true)
	tl.Extra = &Extra{}
	tl.learnActs(acts)
	tl.learnActs(acts)
	for in, want := range map[string]bool{"GET http://a.test/setup as bob": true, "GET http://a.test/x/7/go as bob": true, "GET http://a.test/setups as bob": false,
		"GET http://a.test/orders as bob": false} {
		if tl.Acts("request_as", in) != want || tl.ReadOnly("request_as", in) == want {
			t.Errorf("%s: want %v", in, want)
		}
	}
	if !tl.Helper().Acts("run_shell", `curl "$B/setup"`) || tl.Acts("run_shell", "ls /setup") {
		t.Error("shell")
	}
	if r := call(tl, "http_request", map[string]string{"method": "GET", "url": "http://127.0.0.1:1/setup"}); r.Ran {
		t.Error("ran with nobody to ask")
	}
}

func TestLoginsInScriptsCount(t *testing.T) {
	const cmd = `curl -s -i http://127.0.0.1:9/login -d '{"username": "bob", "password": "x"}'`
	if u, who := scriptLogin(cmd); u != "http://127.0.0.1:9/login" || who != "bob" {
		t.Fatal(u, who)
	}
	if _, who := scriptLogin(`python3 -c "requests.post('http://a.test/api/login', json={'email': 'b@x.test', 'password': 'y'})"`); who != "b@x.test" {
		t.Error(who)
	}
	if u, _ := scriptLogin("curl http://a.test/login"); u != "" {
		t.Error("reading a login page is no login")
	}
	tl := newTools(t, true)
	tl.Extra = &Extra{}
	fail := func() {
		tl.countLogins("http://127.0.0.1:9/login", "bob", "HTTP/1.1 401 Unauthorized\n\nInvalid password")
	}
	for range 3 {
		fail()
	}
	tl.countLogins("http://127.0.0.1:9/login", "bob", "") // shows nothing, so it says nothing
	if tl.tooManyLogins("POST", "http://127.0.0.1:9/login", "username=bob") != "" {
		t.Error("stopped after three")
	}
	fail()
	if r := call(tl, "run_shell", map[string]string{"command": cmd}); r.Ran || !strings.Contains(r.Out, "could lock") {
		t.Errorf("a fifth try ran: %s", r.Out)
	}
	tl.countLogins("http://127.0.0.1:9/login", "bob", "HTTP/1.1 200 OK")
	if tl.tooManyLogins("POST", "http://127.0.0.1:9/login", "username=bob") != "" {
		t.Error("a login that worked doesn't clear the count")
	}
}

func TestFormatForms(t *testing.T) {
	forms := [][4]any{
		{"GET", "https://acme.test/search", []any{"q(search)", "ref(hidden)"}, "search form, no submit button"},
		{"POST", "https://acme.test/upload", []any{"avatar(file)", "caption"}, ""},
		{"GET", "https://acme.test/search", []any{"q(search)", "ref(hidden)"}, "search form, no submit button"},
		{"INPUTS", "https://acme.test/profile", []any{"#bio", "token(hidden)"}, "fields outside any form"},
		{"POST", "https://acme.test/hidden", []any{"next(hidden)"}, "hidden form"},
	}
	got := formatForms(forms)
	if len(got) != 4 {
		t.Fatalf("dedupe: %q", got)
	}
	for _, want := range []string{"q(search)", "ref(hidden)", "avatar(file)", "fields outside any form", "hidden form", "no submit button"} {
		if !strings.Contains(strings.Join(got, "\n"), want) {
			t.Errorf("no %q in %q", want, got)
		}
	}
}
