package tools

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"osm/internal/caido"
)

// Against a real Caido that allows guests and has a project open: OSM_CAIDO=http://127.0.0.1:18080.
func TestCaidoLive(t *testing.T) {
	addr := os.Getenv("OSM_CAIDO")
	if addr == "" {
		t.Skip("OSM_CAIDO is not set")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") == "" {
			w.WriteHeader(401)
			return
		}
		w.Write([]byte(`{"email":"bob@x.test"}`))
	}))
	defer srv.Close()
	tl := newTools(t, true)
	cl, err := caido.New(caido.Config{URL: addr})
	if err != nil {
		t.Fatal(err)
	}
	if err := cl.Login(context.Background(), func(string, string) {}); err != nil {
		t.Fatal(err)
	}
	tl.Extra = &Extra{Caido: cl, Accounts: map[string]Account{"alice": {Headers: map[string]string{"Cookie": "sid=alice-secret-1"}},
		"bob": {Headers: map[string]string{"Cookie": "sid=bob-secret-22"}, Private: []string{"bob@x.test"}}}}
	u := srv.URL + "/api/orders/7"
	r := tl.Call(context.Background(), "request_as", `{"account":"all","method":"GET","url":"`+u+`"}`)
	if !strings.Contains(r.Out, "PROVEN: IDOR") || cl.Err() != nil {
		t.Fatalf("%s\n%v", r.Out, cl.Err())
	}
	tl.Call(context.Background(), "http_request", `{"method":"POST","url":"`+srv.URL+`/api/note","body":"{\"a\":1}"}`)
	rs, err := cl.Search(context.Background(), `req.port.eq:`+srv.URL[strings.LastIndex(srv.URL, ":")+1:], 50, 0)
	if err != nil || len(rs) < 7 || !rs[0].Mine || rs[0].Method != "POST" || rs[0].Status != 401 {
		t.Fatalf("recorded %+v, %v", rs, err)
	}
	last := rs[len(rs)-1]
	if got, err := cl.Get(context.Background(), last.ID); err != nil || got.URL() != u || !strings.Contains(got.Raw, "GET /api/orders/7 HTTP/1.1\r\nHost: ") {
		t.Fatalf("%+v %v", got, err)
	}
	if out := tl.Call(context.Background(), "caido_read", `{"id":"`+last.ID+`"}`).Out; strings.Contains(out, "secret") {
		t.Fatalf("a login reached the model:\n%s", out)
	}
	// what the guide teaches works in this Caido
	for _, f := range regexp.MustCompile(`(?m)^- [^:\n]+: ((?:req|resp)\..*)$`).FindAllStringSubmatch(caidoGuide, -1) {
		if _, err := cl.Search(context.Background(), f[1], 1, 0); err != nil {
			t.Errorf("%s: %v", f[1], err)
		}
	}
	name := fmt.Sprint("osm-test-", time.Now().UnixNano())
	for _, a := range []string{`{"action":"replay_tab","name":"tab-1","id":"` + last.ID + `"}`, `{"action":"create_scope","name":"s-1","in":"*.acme.test, b.test","out":"x.acme.test"}`,
		`{"action":"create_project","name":"` + name + `"}`} {
		if out := tl.Call(context.Background(), "caido_do", a).Out; strings.HasPrefix(out, "(") {
			t.Errorf("%s: %s", a, out)
		}
	}
	for _, w := range append([]string{""}, caido.Lists...) {
		out := tl.Call(context.Background(), "caido_show", `{"what":"`+w+`"}`).Out
		if t.Logf("show %s:\n%s", w, out); strings.HasPrefix(out, "(") || w == "" && !strings.Contains(out, name+"  <- open now") {
			t.Errorf("show %q: %s", w, out)
		}
	}
	// Caido is an open proxy on loopback, which is in scope: the jail must not reach it
	if out := tl.Call(context.Background(), "run_shell", `{"command":"curl -sS -m 5 `+addr+`/"}`).Out; !strings.Contains(out, "curl: (7)") || strings.Contains(out, "Caido") {
		t.Fatalf("the jail reached Caido:\n%s", out)
	}
}
