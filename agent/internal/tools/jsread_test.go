package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"osm/internal/js"
	"osm/internal/recon"
)

// An app as bundlers make it: holes stand in a script that loads later and in the original code of a source map, each
// with a safe twin beside it.
func TestReadsAnAppsScripts(t *testing.T) {
	t.Parallel()
	needNet(t)
	src, _ := json.Marshal(map[string]any{"version": 3, "sources": []string{"webpack://shop/./src/Search.tsx", "webpack://shop/./src/Safe.tsx", "webpack://shop/./node_modules/x/i.js", "../../../../../escape.ts", "webpack://shop/./node_modules/big/i.js", "webpack://shop/./src/both", "webpack://shop/./src/both/x.ts"},
		"sourcesContent": []string{
			"const q = new URLSearchParams(location.search).get('term');\nresults.innerHTML = 'You searched ' + q;\napi.delete(`/api/coupons/${coupon.id}`);",
			"const q = new URLSearchParams(location.search).get('safe');\nresults.innerHTML = DOMPurify.sanitize(q);",
			"window.addEventListener('message', e => eval(e.data))", "export {}", "x", "a", "b"}})
	files := map[string]string{
		"/":                          `<script src="/static/js/main.js"></script><script src="/static/js/lost.js"></script><script src="http://cdn.test/other.js"></script>`,
		"/static/js/main.js":         `r.u=e=>"static/js/"+e+"."+{7:"ab12"}[e]+".chunk.js";n.innerHTML=new URLSearchParams(location.search).get("term")` + "\n//# sourceMappingURL=main.js.map",
		"/static/js/main.js.map":     string(src),
		"/static/js/7.ab12.chunk.js": `window.addEventListener("message",function(e){setToken(e.data.t)});window.addEventListener("message",function(e){if(e.origin===location.origin)setUser(e.data)});fetch("/api/admin/refunds",{method:"POST",body:JSON.stringify({order:o,amount:a})})`,
		"/static/js/lost.js":         `const k={clientSecret:"f3Jk29dLqPz81mXv"};` + "\n//# sourceMappingURL=lost.js.map",
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html")
		}
		fmt.Fprint(w, body)
	}))
	t.Cleanup(srv.Close)
	tl := newTools(t, true)
	tl.Box.Spill, tl.Extra = tl.Box.Home, &Extra{Accounts: map[string]Account{"alice": {Headers: map[string]string{"Cookie": "sid=alice-session-1"}, Private: []string{"alice@private.test"}}}}
	outside := t.TempDir() // a command in the jail left a link where osm will write
	if err := os.Symlink(outside, filepath.Join(tl.Box.Spill, "js")); err != nil {
		t.Fatal(err)
	}
	out := call(tl, "request_as", map[string]string{"account": "anonymous", "url": srv.URL + "/"}).Out
	for _, want := range []string{`the address parameter "term" is put into the page as HTML  [src/Search.tsx:2]`, "takes a message from any site: no check of the origin  [/static/js/7.ab12.chunk.js:1",
		"/api/admin/refunds  POST body: order, amount", "/api/coupons/{id}  DELETE", "clientSecret: f3Jk… (16 characters)"} {
		if !strings.Contains(out, want) {
			t.Errorf("lacks %q", want)
		}
	}
	if n := strings.Count(out, "is put into the page") + strings.Count(out, "takes a message"); n != 2 || strings.Contains(out, "1mXv") {
		t.Errorf("%d holes, want 2, or a whole key", n)
	}
	if t.Failed() {
		t.Log(out)
	}
	if strings.Contains(out, "API addresses in this page's scripts") {
		t.Error("the requests are said twice:\n" + out)
	}
	if es, _ := os.ReadDir(outside); len(es) > 0 {
		t.Fatal("osm wrote through the link, outside the sandbox")
	}
	os.Remove(filepath.Join(tl.Box.Spill, "js"))

	tl.told, tl.read = nil, nil
	out = call(tl, "http_request", map[string]string{"method": "GET", "url": srv.URL + "/?again"}).Out
	_, dir, _ := strings.Cut(out, "The code is in ")
	dir, _, _ = strings.Cut(dir, ":")
	if dir == "" || !strings.HasPrefix(dir, tl.Box.Spill) {
		t.Fatalf("no folder:\n%s", out)
	}
	if r := call(tl, "run_shell", map[string]string{"command": "grep -rl DOMPurify " + dir + "; ls " + dir}); !strings.Contains(r.Out, "src/Safe.tsx") || !strings.Contains(r.Out, "escape.ts") {
		t.Error(r.Out)
	}
}

// A big app sends hundreds of requests: what matters must not hide behind "more", and the file has all.
func TestRequestsOfABigApp(t *testing.T) {
	var code strings.Builder
	for i := range 300 {
		fmt.Fprintf(&code, "fetch('/api/thing%d/'+id);fetch('/api/thing%d/'+x,{method:'PUT',body:JSON.stringify({name:n})});\n", i, i)
	}
	code.WriteString("fetch('/api/exports/'+id+'/download')")
	found := readAll([]script{{name: "a.js", code: code.String()}})
	short, all := jsText(found, "/x/osm-found.txt"), jsText(found, "")
	if !strings.Contains(short, "fields:\n/api/exports/{id}/download  GET\n/api/thing0/{id}  GET | PUT body: name\n") || !strings.HasSuffix(short, "… 211 more in /x/osm-found.txt") {
		t.Error(short)
	}
	if strings.Count(all, "\n/api/") != 301 {
		t.Error("the file lacks some")
	}
}

func TestSaysWhatIsNewInTheCode(t *testing.T) {
	dir := t.TempDir()
	page, _ := url.Parse("https://app.acme.test/shop?ref=1")
	look := func(code string) string {
		tl := &Tools{Extra: &Extra{ReconDir: dir}}
		if err := tl.Extra.OpenRecon("acme.test"); err != nil {
			t.Fatal(err)
		}
		tl.Extra.Recon.Record("certs", "acme.test", "certs", "ok", "app.acme.test", []recon.Fact{{From: "acme.test", Rel: "certificate names", To: "app.acme.test", Kind: "host"}})
		out := tl.newInCode(page, readAll([]script{{name: "a.js", code: code}}))
		if err := tl.Extra.Recon.Save(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Millisecond)
		return out
	}
	old := `fetch("/api/orders/"+id);`
	if out := look(old); out != "" {
		t.Errorf("the first look: %s", out)
	}
	if out := look(old + `fetch("/api/refunds/"+id,{method:"POST",body:JSON.stringify({amount:a})})`); !strings.HasSuffix(out, "start here:\ncall POST /api/refunds/{id} body: amount") {
		t.Errorf("%q", out)
	}
	if out := look(old); out != "" {
		t.Errorf("nothing is new: %s", out)
	}
}

func TestHostsInTheCode(t *testing.T) {
	code := `a="https://api-staging.acme.test/v1";b="//App.acme.test/x";c="wss://live.acme.test";d="https://acme-exports.s3.eu-west-1.amazonaws.com/a.csv";
		e="https://s3.amazonaws.com/acme-backups/x";f="https://acme-dev.firebaseio.com";g="https://cdn.jsdelivr.net/npm/x";h="http://www.w3.org/2000/svg";i="https://notacme.test/";j="https://s3.amazonaws.com"`
	var got []string
	for _, x := range hostsIn([]script{{name: "a.js", code: code}}, "app.acme.test") {
		got = append(got, x.Text)
	}
	if want := "api-staging.acme.test live.acme.test acme-exports.s3.eu-west-1.amazonaws.com s3.amazonaws.com/acme-backups acme-dev.firebaseio.com"; strings.Join(got, " ") != want {
		t.Error(got)
	}
}

func TestTheAppsOwnBaseIsSaidOnce(t *testing.T) {
	found := readAll([]script{{name: "a.js", code: "get(){return this.http.get(this.hostServer+'/api/cards/'+id)}all(){return this.http.get(`${this.hostServer}/api/cards`)}x=()=>fetch('/other/list');"}})
	if out := jsText(found, "f"); !strings.HasSuffix(out, "Requests, with their fields (most have {hostServer} in front, which the code sets elsewhere: usually this site):\n/api/cards/{id}  GET\n/api/cards  GET\n/other/list  GET") {
		t.Error(out)
	}
	if left := listed(found["call"]); !left("/api/cards") || left("/api/pets") {
		t.Error("what is listed")
	}
}

// What the browser offers only to a role, and an account gets anyway, is a lead; the same address refused is none.
func TestServedToThoseItIsNotOfferedTo(t *testing.T) {
	t.Parallel()
	tl, base := shop(t)
	calls := js.Read("a.js", `if(u.isAdmin){fetch("/order");fetch("/user/"+u.id);fetch("/none")}else{}`+strings.Repeat(";", 800)+`fetch("/me")`)
	tl.keepGates(calls)
	if l := requests(calls); !strings.HasPrefix(l[0], "/order") || !strings.HasSuffix(l[0], "(offered only to: admin)") {
		t.Errorf("%q", l)
	}
	r := call(tl, "request_as", map[string]string{"account": "all", "url": base + "/order /user/bob /me /none"})
	for _, l := range strings.Split(r.Out, "\n") {
		if p, _, ok := strings.Cut(strings.TrimPrefix(l, base), "  alice "); ok && strings.Contains(l, "STRONG LEAD") != (p == "/order" || p == "/user/bob") {
			t.Error(l)
		}
	}
	if n := strings.Count(r.Out, "STRONG LEAD"); n != 2 {
		t.Errorf("%d leads:\n%s", n, r.Out)
	}
	if r := call(tl, "request_as", map[string]string{"account": "alice", "url": base + "/order"}); !strings.Contains(r.Out, `offers this only to "admin", and the server let in alice`) {
		t.Error(r.Out)
	}
}

// The sandbox's network can lose the end of a big answer: osm notices the silence and asks again.
func TestAStuckScriptIsAskedForAgain(t *testing.T) {
	t.Parallel()
	needNet(t)
	var n atomic.Int32
	gone := make(chan bool)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "8")
		if io.WriteString(w, "let "); n.Add(1) == 1 {
			w.(http.Flusher).Flush()
			<-gone
		}
		io.WriteString(w, "a=1;")
	}))
	defer srv.Close()
	defer close(gone)
	tl := newTools(t, true)
	tl.Extra = &Extra{}
	if out := tl.whole(context.Background(), srv.URL, 1<<20); bodyOf(out) != "let a=1;" || n.Load() != 2 {
		t.Errorf("%d requests: %s", n.Load(), out)
	}
	c := Capped{most: 9 << 20}
	c.Write(make([]byte, 10<<20))
	if len(c.b) != 9<<20 || c.lost != 1<<20 {
		t.Errorf("kept %d, lost %d", len(c.b), c.lost)
	}
}

func TestSinkURLs(t *testing.T) {
	page, _ := url.Parse("https://app.acme.test/search?ref=1&msg=old#top")
	sinks := []js.Find{
		{Kind: "sink", Param: "msg", Try: "<img src=x onerror={{osm}}>"},
		{Kind: "sink", Param: "msg", Try: "<img src=x onerror={{osm}}>"}, // the same lead twice
		{Kind: "sink", Hash: true, Try: "<svg onload={{osm}}>"},
		{Kind: "sink", Param: "next", Try: "javascript:{{osm}}"},
		{Kind: "sink", Text: "document.referrer is put into the page as HTML"},
	}
	want := []string{
		"https://app.acme.test/search?msg=%3Cimg+src%3Dx+onerror%3D{{osm}}%3E&ref=1",
		"https://app.acme.test/search?ref=1&msg=old#%3Csvg%20onload=%7B%7Bosm%7D%7D%3E",
		"https://app.acme.test/search?msg=old&next=javascript%3A{{osm}}&ref=1",
	}
	if got := sinkURLs(page, sinks); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("%q, want %q", got, want)
	}
}
