package tools

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

const sent = "osm=1234*5678"

func TestLanding(t *testing.T) {
	img := "https://acme.test/?q=" + url.QueryEscape("<img src=x onerror={{osm}}>")
	for _, x := range []struct{ page, url, place, first string }{
		{"HTTP/1.1 200 OK\r\nX: <\r\n\r\n<p>" + sent, "", "the page's text", "<img src=x onerror={{osm}}>"},
		{"<p><img src=x onerror=" + sent + ">", img, "the page's text", "<svg/onload={{osm}}>"}, // not the same again
		{"<p>&lt;img src=x onerror=" + sent + "&gt;", img, "the page's text, with < changed on the way", ""},
		{`<input value="<img src=x onerror=` + sent + `>">`, img, `the value attribute, in "`, `"><svg/onload={{osm}}>`},
		{`<input value="&lt;img src=x onerror=` + sent + `">`, img, `the value attribute, in ", with < changed on the way`, `" autofocus onfocus={{osm}} x="`},
		{"<a title='" + sent + "'>", "", "the title attribute, in '", "'><svg/onload={{osm}}>"},
		{"<input value=" + sent + ">", "", "the value attribute, without quotes", "x><svg/onload={{osm}}>"},
		{`<iframe src="` + sent + `">`, "", `the src attribute, in "`, "javascript:{{osm}}"},
		{"<!-- " + sent + " -->", "", "an HTML comment", "--><svg/onload={{osm}}>"},
		{"<TITLE>" + sent + "</TITLE>", "", "a <title>", "</title><svg/onload={{osm}}>"},
		{`<script>f("it's",'` + sent + `')</script>`, "", "a ' string in a script", "'-({{osm}})-'"},
		{"<script>// don't\nf(`" + sent + "`)</script>", "", "a ` string in a script", "${{{osm}}}"},
		{"<script>var a=" + sent + "</script>", "", "a script's code", "({{osm}})"},
		{"<script>/* " + sent + " */</script>", "", "a comment in a script", "</script><svg/onload={{osm}}>"},
		{`<script>var a="</script>` + sent, "", "the page's text", "<img src=x onerror={{osm}}>"},
		{"<script>x.innerHTML=location.hash</script>", "", "what a script of the page makes of the address", "<img src=x onerror={{osm}}>"},
		{"<p>nothing", "", "", ""},
		// a scanner that stands still at the end of a tag, or trusts lengths after ToLower, dies on these
		{"<input " + sent + ">", "", "a tag, between its attributes", "><svg/onload={{osm}}>"},
		{`<input disabled class="a" ` + sent + ">", "", "a tag, between its attributes", "><svg/onload={{osm}}>"},
		{strings.Repeat("\u212a", 40) + `<a title="` + sent + `">`, "", `the title attribute, in "`, `"><svg/onload={{osm}}>`},
	} {
		if x.url == "" {
			x.url = "https://acme.test/?q={{osm}}"
		}
		places, tries := fitting(x.page, sent, x.url, "")
		if p, f := strings.Join(places, "|"), strings.Join(tries[:min(1, len(tries))], ""); p != x.place || f != x.first || len(tries) > 3 {
			t.Errorf("%s\n%q, first %q; want %q, %q", x.page, p, tries, x.place, x.first)
		}
	}
}

func TestInstead(t *testing.T) {
	for in, want := range map[string]string{
		"https://a.test/s?a=1&q=<b>{{osm}}&z=%2B": "https://a.test/s?a=1&q=%3Ci%20%7B%7Bosm%7D%7D&z=%2B",
		"https://a.test/s?q=%7B%7Bosm%7D%7D#top":  "https://a.test/s?q=%3Ci%20%7B%7Bosm%7D%7D#top",
		"https://a.test/#/find?q={{osm}}":         "https://a.test/#/find?q=%3Ci%20%7B%7Bosm%7D%7D",
		"https://a.test/#<img src=x a={{osm}}>":   "https://a.test/#%3Ci%20%7B%7Bosm%7D%7D",
		"https://a.test/{{osm}}?a=1":              "", // in the path: left to the model
	} {
		if got := instead(in, "<i {{osm}}"); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}

func FuzzFitting(f *testing.F) {
	for _, s := range []string{"<input ", `<a b="`, "<!--", "<script>'\\", "<script>/*", "<a =", "<a b=", "</", "<title></TITLE", "\u212a<", "HTTP/1.1\r\n\r\n"} {
		f.Add(s, ">")
	}
	f.Fuzz(func(t *testing.T, before, after string) {
		fitting(before+sent+after, sent, "https://acme.test/?q={{osm}}", "")
		fitting(before+"<i a="+sent+after, sent, "https://acme.test/?q=<i a={{osm}}", "")
		fitting(before, sent, "https://acme.test/#{{osm}}", after)
	})
}

// One plain payload each: osm finds the one that runs there, and says which.
func TestProveXSSFitsThePlace(t *testing.T) {
	t.Parallel()
	needBrowser(t)
	var mu sync.Mutex
	pages := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		pages[r.URL.Path]++
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		q := r.URL.Query().Get("q")
		noTag := strings.NewReplacer("<", "&lt;", ">", "&gt;").Replace(q)
		fmt.Fprint(w, map[string]string{
			"/double": `<script>console.log("` + q + `")</script>`, "/single": `<script>console.log('` + noTag + `')</script>`,
			"/template": "<script>console.log(`" + noTag + "`)</script>", "/code": "<script>var a=" + noTag + ";</script>",
			"/value": `<input value="` + q + `">`, "/focus": `<input value="` + noTag + `">`, "/bare": "<input value=" + q + ">",
			"/title": "<title>" + q + "</title>", "/comment": "<!-- " + q + " -->", "/frame": `<iframe src="` + noTag + `"></iframe>`,
			"/hash": "<p id=x></p><script>x.innerHTML=decodeURIComponent(location.hash.slice(1))</script>",
			"/safe": "<p>" + html.EscapeString(q) + `</p><input value="` + html.EscapeString(q) + `">`}[r.URL.Path])
	}))
	defer srv.Close()
	tl := newTools(t, true)
	tl.Extra = &Extra{}
	var asked []string
	tl.Ask = func(_ context.Context, _, in string) bool {
		mu.Lock()
		defer mu.Unlock()
		asked = append(asked, in)
		return true
	}
	script := url.QueryEscape("<script>{{osm}}</script>")
	var wg sync.WaitGroup
	few := make(chan bool, 3)
	for path, ran := range map[string]string{"/double": `"-({{osm}})-"`, "/single": "'-({{osm}})-'", "/template": "${{{osm}}}", "/code": "({{osm}})", "/value": `"><svg/onload={{osm}}>`,
		"/focus": `" autofocus onfocus={{osm}} x="`, "/bare": "x><svg/onload={{osm}}>", "/title": "</title><svg/onload={{osm}}>", "/comment": "--><svg/onload={{osm}}>",
		"/frame": "javascript:{{osm}}", "/hash": "<img src=x onerror={{osm}}>", "/safe": ""} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			few <- true
			defer func() { <-few }()
			at := srv.URL + path + "?q=" + script
			if path == "/hash" {
				at = srv.URL + path + "#" + script
			}
			r := tl.proveXSS(context.Background(), anonymous, at, "", "", "", "", false)
			if r.Verdict == nil || r.Verdict.OK != (ran != "") {
				t.Errorf("%s: %s", path, r.Out)
			} else if ran != "" && !strings.HasSuffix(r.Verdict.Claim, instead(at, ran)) {
				t.Errorf("%s: the claim names %s, want %s", path, r.Verdict.Claim, instead(at, ran))
			}
		}()
	}
	wg.Wait()
	if n := pages["/safe"]; n > 3 { // the page, the browser, and one try without a <
		t.Error("requests to a page that escapes:", n)
	}
	for _, in := range asked {
		if !strings.Contains(in, "up to 3 more") {
			t.Error("the question hides the other tries:", in)
		}
	}
}
