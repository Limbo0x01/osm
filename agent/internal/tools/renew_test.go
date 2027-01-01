package tools

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestLoggedOutShapes(t *testing.T) {
	for out, want := range map[string]bool{
		"HTTP/1.1 401 Unauthorized\r\n\r\nno":                               true,
		"HTTP/1.1 302 Found\r\nLocation: /login\r\n\r\n":                    true,
		"HTTP/1.1 403 Forbidden\r\n\r\n{\"error\":\"token expired\"}":       true,
		"HTTP/1.1 403 Forbidden\r\n\r\n{\"error\":\"session has expired\"}": true,
		"HTTP/1.1 403 Forbidden\r\n\r\nnot yours":                           false,
		"HTTP/1.1 200 OK\r\n\r\nyour token expired yesterday":               false,
		"HTTP/1.1 404 Not Found\r\n\r\nno":                                  false,
	} {
		if got := loggedOut(out); got != want {
			t.Errorf("loggedOut(%q) = %v, want %v", out, got, want)
		}
	}
}

func TestLoginBodyEscapes(t *testing.T) {
	l := &Login{Body: `{"email":"{{user}}","password":"{{pass}}"}`, User: "a@b.test", Pass: `p"a\ss`}
	var doc map[string]string
	if err := json.Unmarshal([]byte(loginBody(l)), &doc); err != nil || doc["password"] != l.Pass || doc["email"] != l.User {
		t.Errorf("json body %s: %v %v", loginBody(l), doc, err)
	}
	f := &Login{Body: "email={{user}}&password={{pass}}", User: "a@b.test", Pass: "p&a=s s"}
	if got := loginBody(f); got != "email=a%40b.test&password=p%26a%3Ds+s" {
		t.Errorf("form body %s", got)
	}
}

func TestCheckLogin(t *testing.T) {
	good := Account{Headers: map[string]string{"Authorization": "Bearer old"}, Scope: "app.acme.test",
		Login: &Login{URL: "https://app.acme.test/api/login", Body: `{"u":"{{user}}","p":"{{pass}}"}`, User: "a", Pass: "b", Token: "data.access_token"}}
	if err := CheckAccount("alice", good); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*Account){
		"out of scope":   func(a *Account) { a.Login.URL = "https://evil.test/login" },
		"no placeholder": func(a *Account) { a.Login.Body = "{}" },
		"no password":    func(a *Account) { a.Login.Pass = "" },
		"bad token":      func(a *Account) { a.Login.Token = "data..token" },
		"bad value":      func(a *Account) { a.Login.Value = "Bearer x" },
	} {
		a := good
		l := *good.Login
		a.Login = &l
		mut(&a)
		if err := CheckAccount("alice", a); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// An expired bearer token is renewed by replaying the stored login, once for parallel refusals, and neither the
// password nor the new token reaches the model.
func TestStoredLoginRenewsToken(t *testing.T) {
	t.Parallel()
	needNet(t)
	var mu sync.Mutex
	logins := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/api/login":
			var doc map[string]string
			json.NewDecoder(r.Body).Decode(&doc)
			logins++
			if doc["email"] != "bob@acme.test" || doc["password"] != "bob-password-9" {
				w.WriteHeader(401)
				return
			}
			fmt.Fprint(w, `{"data":{"access_token":"fresh-token-77"}}`)
		case "/staff":
			w.WriteHeader(403)
			fmt.Fprint(w, "not yours")
		default:
			if r.Header.Get("Authorization") != "Bearer fresh-token-77" {
				w.WriteHeader(401)
				return
			}
			fmt.Fprint(w, "hello "+r.Header.Get("Authorization"))
		}
	}))
	defer srv.Close()
	tl := newTools(t, true)
	tl.Extra = &Extra{Accounts: map[string]Account{"bob": {
		Headers: map[string]string{"Authorization": "Bearer stale-token-11"},
		Login:   &Login{URL: srv.URL + "/api/login", Body: `{"email":"{{user}}","password":"{{pass}}"}`, User: "bob@acme.test", Pass: "bob-password-9", Token: "data.access_token"},
	}}}
	r := call(tl, "request_as", map[string]string{"method": "GET", "url": srv.URL + "/{1-6}", "account": "bob"})
	if strings.Count(r.Out, "bob 200") == 0 || strings.Contains(r.Out, "bob 401") {
		t.Fatalf("%s", r.Out)
	}
	for _, secret := range []string{"fresh-token-77", "bob-password-9", "stale-token-11"} {
		if strings.Contains(r.Out, secret) {
			t.Errorf("%s shown to the model", secret)
		}
	}
	call(tl, "request_as", map[string]string{"method": "GET", "url": srv.URL + "/staff", "account": "bob"}) // refused, not expired
	mu.Lock()
	defer mu.Unlock()
	if logins != 1 {
		t.Errorf("logged in %d times", logins)
	}
}

// A cookie login, and a wrong password: one attempt, then it stops instead of hammering the login.
func TestStoredLoginCookiesAndFailureStops(t *testing.T) {
	t.Parallel()
	needNet(t)
	var mu sync.Mutex
	logins := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path == "/login" {
			logins++
			r.ParseForm()
			if r.Form.Get("password") != "right-password-1" {
				w.WriteHeader(401)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "new-cookie-55", Path: "/"})
			fmt.Fprint(w, "welcome")
			return
		}
		if r.Header.Get("Cookie") != "sid=new-cookie-55" {
			w.WriteHeader(403)
			fmt.Fprint(w, "session expired")
			return
		}
		fmt.Fprint(w, "hello")
	}))
	defer srv.Close()
	mk := func(pass string) *Tools {
		tl := newTools(t, true)
		tl.Extra = &Extra{Accounts: map[string]Account{"bob": {
			Headers: map[string]string{"Cookie": "sid=old-cookie-33"},
			Login:   &Login{URL: srv.URL + "/login", Body: "email={{user}}&password={{pass}}", User: "bob@acme.test", Pass: pass},
		}}}
		return tl
	}
	if r := call(mk("right-password-1"), "request_as", map[string]string{"method": "GET", "url": srv.URL + "/me", "account": "bob"}); !strings.Contains(r.Out, "200 OK") || strings.Contains(r.Out, "new-cookie") {
		t.Fatalf("%s", r.Out)
	}
	tl := mk("wrong-password-2")
	for range 3 {
		call(tl, "request_as", map[string]string{"method": "GET", "url": srv.URL + "/me", "account": "bob"})
	}
	mu.Lock()
	defer mu.Unlock()
	if logins != 2 { // one good, one failed; the failures after that wait out renewEvery
		t.Errorf("login attempts %d", logins)
	}
}

func TestApplyLoginAnswer(t *testing.T) {
	hs := map[string]string{"authorization": "Bearer stale-token-11", "Cookie": "sid=old"}
	l := &Login{Token: "data.access_token"}
	if !applyLoginAnswer(l, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"data\":{\"access_token\":\"fresh-token-77\"}}", hs) ||
		hs["Authorization"] != "Bearer fresh-token-77" || len(hs) != 2 {
		t.Errorf("token answer: %v", hs)
	}
	hs = map[string]string{"cookie": "sid=old"}
	if !applyLoginAnswer(&Login{}, "HTTP/1.1 302 Found\r\nSet-Cookie: sid=new-55; Path=/; HttpOnly\r\nSet-Cookie: pref=dark; Path=/\r\nLocation: /me\r\n\r\n", hs) ||
		hs["Cookie"] != "sid=new-55; pref=dark" || len(hs) != 1 {
		t.Errorf("cookie answer: %v", hs)
	}
	for name, ans := range map[string]string{
		"refused":     "HTTP/1.1 401 Unauthorized\r\n\r\n{\"data\":{\"access_token\":\"x\"}}",
		"no token":    "HTTP/1.1 200 OK\r\n\r\n{\"data\":{}}",
		"not json":    "HTTP/1.1 200 OK\r\n\r\nwelcome",
		"empty token": "HTTP/1.1 200 OK\r\n\r\n{\"data\":{\"access_token\":\"\"}}",
	} {
		if applyLoginAnswer(l, ans, map[string]string{}) {
			t.Errorf("%s accepted", name)
		}
	}
	if applyLoginAnswer(&Login{}, "HTTP/1.1 200 OK\r\n\r\nwelcome", map[string]string{}) {
		t.Error("answer without cookies accepted")
	}
	custom := &Login{Token: "t", Header: "X-Auth", Value: "Token {{token}}"}
	hs = map[string]string{}
	if !applyLoginAnswer(custom, "HTTP/1.1 200 OK\r\n\r\n{\"t\":\"abc-123\"}", hs) || hs["X-Auth"] != "Token abc-123" {
		t.Errorf("custom header: %v", hs)
	}
}

func TestStoredPasswordIsMasked(t *testing.T) {
	tl := &Tools{Extra: &Extra{Accounts: map[string]Account{"bob": {
		Headers: map[string]string{"Authorization": "Bearer stale-token-11"},
		Login:   &Login{URL: "https://app.acme.test/login", Body: "{{pass}}", Pass: "bob-password-9"},
	}}}}
	if got := tl.maskLogins("pw bob-password-9 tok stale-token-11"); strings.Contains(got, "bob-password-9") || strings.Contains(got, "stale-token-11") {
		t.Errorf("not masked: %s", got)
	}
}
