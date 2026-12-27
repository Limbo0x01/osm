package tools

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// An app as bundlers make it: holes stand in a script that loads later and in the original code of a source map, each
// with a safe twin beside it.
func TestReadsAnAppsScripts(t *testing.T) {
	t.Parallel()
	needNet(t)
	src, _ := json.Marshal(map[string]any{"version": 3, "sources": []string{"webpack://shop/./src/Search.tsx", "webpack://shop/./src/Safe.tsx", "webpack://shop/./node_modules/x/i.js", "../../../../../escape.ts"},
		"sourcesContent": []string{
			"const q = new URLSearchParams(location.search).get('term');\nresults.innerHTML = 'You searched ' + q;\napi.delete(`/api/coupons/${coupon.id}`);",
			"const q = new URLSearchParams(location.search).get('safe');\nresults.innerHTML = DOMPurify.sanitize(q);",
			"window.addEventListener('message', e => eval(e.data))", "export {}"}})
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
