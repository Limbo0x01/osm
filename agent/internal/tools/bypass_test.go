package tools

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"osm/internal/scope"
)

func TestBypass(t *testing.T) {
	needNet(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.RequestURI
		switch {
		case p == "/admin/users", p == "/any/x", p == "/shut":
			w.WriteHeader(403)
		case p == "/./admin/users": // curl would send the plain path
			fmt.Fprint(w, "every user")
		case strings.HasPrefix(p, "/any/"), p == "/open":
			fmt.Fprint(w, "<app>") // a page for any address
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	tl := newTools(t, true)
	tl.Extra = &Extra{Accounts: map[string]Account{"alice": {Headers: map[string]string{"Cookie": "sid=alice-session"}}}}
	ask := func(path string) string {
		return call(tl, "request_as", map[string]string{"account": "alice", "method": "GET", "url": srv.URL + path}).Out
	}
	for path, want := range map[string]string{"/admin/users{bypass}": "LEAD: " + srv.URL + "/./admin/users is answered", "/any/x{bypass}": "No other spelling", "/shut{bypass}": "No other spelling",
		"/open{bypass}": "isn't refused", "/{bypass}": "not run", "/a?x={bypass}": "not run", "/a{bypass}/b": "not run"} {
		if out := ask(path); !strings.Contains(out, want) {
			t.Errorf("%s: %s", path, out)
		}
	}
	tl.Scope, _ = scope.Parse("127.0.0.1,shop.test") // a program's app: only with the user's word
	if out := ask("/admin/users{bypass}"); !strings.Contains(out, "/rules guess") {
		t.Errorf("without the user's word: %s", out)
	}
}

func TestProveRedirectAndHeader(t *testing.T) {
	needNet(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("v")
		head := "HTTP/1.1 302 Found\r\nLocation: "
		switch r.URL.Path {
		case "/open":
			head += v
		case "/prefix": // only what starts with one slash
			if !strings.HasPrefix(v, "/") || strings.HasPrefix(v, "//") {
				v = "/"
			}
			head += v
		case "/query":
			head += "/login?next=" + v
		case "/glued":
			head += "https://shop.test" + v
		case "/lang":
			head = "HTTP/1.1 200 OK\r\nX-Lang: " + v
		case "/body":
			head = "HTTP/1.1 200 OK\r\nX-A: b\r\n\r\n" + v
		case "/clean":
			head = "HTTP/1.1 200 OK\r\nX-Lang: " + strings.NewReplacer("\r", "", "\n", "").Replace(v)
		}
		c, _, _ := w.(http.Hijacker).Hijack()
		fmt.Fprint(c, head+"\r\nConnection: close\r\n\r\n")
		c.Close()
	}))
	defer srv.Close()
	tl := newTools(t, true)
	tl.Extra = &Extra{}
	call(tl, "load", map[string]string{"name": "proofs"})
	for x, want := range map[[2]string]bool{{"redirect", "/open?v="}: true, {"redirect", "/prefix?v="}: true, {"redirect", "/glued?v="}: true, {"redirect", "/query?v="}: false,
		{"header", "/lang?v=en"}: true, {"header", "/body?v=en"}: false, {"header", "/clean?v=en"}: false} {
		r := call(tl, "prove_injection", map[string]string{"kind": x[0], "account": anonymous, "url": srv.URL + x[1] + marker})
		if r.Verdict == nil || r.Verdict.OK != want {
			t.Errorf("%v: %s", x, r.Out)
		}
	}
}

func TestOwner(t *testing.T) {
	tl := world(t, "acme.test", func(service, path string, _ url.Values, _ string) (int, string) {
		switch service + "/" + path {
		case "rdap.org/domain/acme.test":
			return 200, `{"entities":[{"roles":["registrant"],"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Jane Roe"],["kind",{},"text","individual"]]]},
				{"roles":["registrar"],"vcardArray":["vcard",[["fn",{},"text","Names Inc."]]]}],"events":[{"eventAction":"registration","eventDate":"2001-02-03T00:00:00Z"}],"nameservers":[{"ldhName":"NS1.ACME.TEST"}]}`
		case "rdap.org/autnum/64500":
			return 200, `{"name":"ACME-NET","entities":[{"roles":["registrant"],"vcardArray":["vcard",[["fn",{},"text","Acme Corporation"]]]}]}`
		}
		return 404, ""
	})
	for q, want := range map[string]string{"www.acme.test": "registrant a person\nregistrar Names Inc.\nregistration 2001-02-03\nname servers ns1.acme.test", "AS64500": "registrant Acme Corporation", "9.9.9.9": "no registry", "10.0.0.1": "not run"} {
		if out := lookup(tl, "owner", q).Out; !strings.Contains(out, want) || strings.Contains(out, "Jane") {
			t.Errorf("%s: %s", q, out)
		}
	}
}
