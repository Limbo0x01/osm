package tools

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// An app split into pieces, as SvelteKit and Vite ship it: the addresses are in files only other files name.
func TestScriptsInPiecesAreFollowed(t *testing.T) {
	t.Parallel()
	needNet(t)
	var got atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".js") {
			got.Add(1)
		}
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<link href="/app/entry/start.js" rel="modulepreload"><script>import("/app/entry/app.js")</script>`)
		case "/app/entry/start.js":
			fmt.Fprint(w, `import{a}from"../chunks/a.js"`)
		case "/app/entry/app.js":
			fmt.Fprint(w, `const d=["../nodes/0.js","../nodes/1.js","../chunks/a.js"];import "https://evil.test/x.js"`)
		case "/app/nodes/1.js":
			fmt.Fprint(w, "import'../entry/app.js';fetch(`/api/v2/notes/${id}`)")
		case "/app/chunks/a.js":
			fmt.Fprint(w, `get("/api/v2/passphrase/")+"/api/v2/users/all"`)
		default:
			w.WriteHeader(404)
			fmt.Fprint(w, `"/api/v2/not-there"`)
		}
	}))
	defer srv.Close()
	tl := newTools(t, true)
	tl.Extra = &Extra{Accounts: map[string]Account{"bob": {Headers: map[string]string{"Cookie": "sid=12345678"}}}}
	out := call(tl, "request_as", map[string]string{"account": "bob", "method": "GET", "url": srv.URL + "/"}).Out
	if !strings.Contains(out, "/api/v2/notes/${id}") || !strings.Contains(out, "/api/v2/users/all") || strings.Contains(out, "not-there") {
		t.Errorf("%s", out)
	}
	if got.Load() != 5 {
		t.Errorf("%d scripts read, want each of 5 once", got.Load())
	}
}
