package tools

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"osm/internal/caido"
)

// The model sees every project and host by name, findings of in-scope hosts only, and changes nothing without being allowed to.
func TestCaidoShowAndDo(t *testing.T) {
	opened, replayed := "", 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		has := func(s string) bool { return strings.Contains(string(b), s) }
		switch {
		case has("selectProject"):
			opened = string(b)
			io.WriteString(w, `{"data":{"selectProject":{"error":null}}}`)
		case has("createReplaySession") || has("renameReplaySession"):
			replayed++
			io.WriteString(w, `{"data":{"createReplaySession":{"session":{"id":"3"}}}}`)
		case has("projects"):
			io.WriteString(w, `{"data":{"projects":[{"id":"p1","name":"acme","status":"READY"},{"id":"p2","name":"Shop","status":"READY"}],"currentProject":{"project":{"id":"p1"}}}}`)
		case has("currentProject"):
			io.WriteString(w, `{"data":{"runtime":{"version":"1"},"currentProject":{"project":{"name":"acme"}}}}`)
		case has("sitemapRootEntries"):
			io.WriteString(w, `{"data":{"sitemapRootEntries":{"nodes":[{"label":"127.0.0.1","metadata":{"port":3000}},{"label":"app.acme.test","metadata":{"isTls":true,"port":443}}]}}}`)
		case has("findings"):
			io.WriteString(w, `{"data":{"findingsByOffset":{"nodes":[{"title":"IDOR","reporter":"osm","request":{"id":"4","method":"GET","host":"127.0.0.1","port":3000,"path":"/a","query":"token=s3cret-1"}},{"title":"private one","request":{"id":"5","host":"app.acme.test","port":443,"isTls":true}}]}}}`)
		case has("request(id"):
			io.WriteString(w, `{"data":{"request":{"id":"5","host":"app.acme.test","port":443,"isTls":true,"path":"/"}}}`)
		case has("HTTPQL") && has("NOT"):
			io.WriteString(w, `{"data":null,"errors":[{"message":"Invalid HTTPQL query"}]}`)
		default:
			io.WriteString(w, `{"data":{"scopes":[],"replaySessionCollections":{"nodes":[]},"requestsByOffset":{"nodes":[{"id":"5","host":"app.acme.test","port":443,"isTls":true}]}}}`)
		}
	}))
	defer srv.Close()
	tl := newTools(t, true)
	cl, _ := caido.New(caido.Config{URL: srv.URL, Token: "t"})
	tl.Extra = &Extra{Caido: cl}
	asked := ""
	tl.Ask = func(_ context.Context, tool, in string) bool {
		if !tl.ReadOnly(tool, in) {
			asked = tool + " " + in
			return false
		}
		return true
	}
	out := call(tl, "caido_show", map[string]string{}).Out
	for _, want := range []string{"Open project: acme", "acme  <- open now", "Shop", "https://app.acme.test  (not in osm's scope)", "IDOR (by osm) on #4", "left out, not in osm's scope: app.acme.test"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "private one") || strings.Contains(out, "s3cret") {
		t.Errorf("too much:\n%s", out)
	}
	if out := call(tl, "caido_search", map[string]string{"filter": ""}).Out; !strings.Contains(out, "app.acme.test") {
		t.Errorf("the host left out isn't named: %s", out)
	}
	if out := call(tl, "caido_search", map[string]string{"filter": "NOT x"}).Out; !strings.Contains(out, "ncont") {
		t.Errorf("no help with the filter: %s", out)
	}
	open := map[string]string{"action": "open_project", "name": "shop"}
	if call(tl, "caido_do", open); asked != "caido_do caido open_project shop" || opened != "" {
		t.Errorf("asked %q, opened %q", asked, opened)
	}
	tl.Ask = nil
	if out := call(tl, "caido_do", open).Out; out != "opened the project shop" || !strings.Contains(opened, "p2") {
		t.Errorf("%s, %s", out, opened)
	}
	if out := call(tl, "caido_do", map[string]string{"action": "open_project", "name": "nope"}).Out; !strings.Contains(out, "it has: acme, Shop") {
		t.Error(out)
	}
	if out := call(tl, "caido_do", map[string]string{"action": "replay_tab", "name": "x", "id": "5"}).Out; !strings.Contains(out, "not done") || replayed != 0 {
		t.Errorf("a tab for a host outside the scope: %s", out)
	}
	if how := tl.Offer(context.Background(), "show all projects in caido"); !strings.Contains(how, "caido_show") {
		t.Error("no guide")
	}
	if how := tl.Offer(context.Background(), "and caido again"); how != "" {
		t.Error("the guide came twice")
	}
}
