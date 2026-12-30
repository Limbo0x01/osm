package tools

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"osm/internal/recon"
	"osm/internal/scope"
)

func TestWebArchives(t *testing.T) {
	t.Parallel()
	down := map[string]bool{"index.commoncrawl.org": true}
	tl := world(t, "acme.test", func(service, path string, q url.Values, body string) (int, string) {
		switch {
		case down[service]:
			return 404, "<h1>Temporarily Offline</h1>"
		case service == "web.archive.org" && strings.HasPrefix(path, "cdx/") && q.Get("url") == "acme.test" && q.Get("matchType") == "domain":
			return 200, `[["original","timestamp"],
				["https://acme.test/blog/hello","20190101000000"],
				["https://acme.test/api/users/4711/export?format=pdf&token=S3cretS3cret","20200101000000"],
				["https://acme.test/api/users/4712/export?lang=en","20200101000000"],
				["https://acme.test/find?zq=a","20200101000000"],
				["https://acme.test/find?zq=b&a1=1&a2=1&a3=1&a4=1&a5=1&a6=1&a7=1&a8=1&%27x=1","20200101000000"],
				["https://acme.test/reset/bob@mail.test","20200101000000"],
				["https://old.acme.test:443/backup/site.sql","20180101000000"],
				["https://acme.test/logo.png","20180101000000"],
				["https://acme.test/.well-known/gpc.json","20180101000000"],
				["https://acme.test/sitemap-2.xml","20180101000000"],
				["https://acme.test/static/main.4f1c22.js","20190505000000"],
				["https://acme.test/static/main.9ab077.js","20210505000000"],
				["https://acme.test/static/jquery.min.js","20210505000000"],
				["https://acme.test.evil.example/login","20210505000000"]]`
		case service == "web.archive.org" && path == "web/20210505000000id_/https://acme.test/static/main.9ab077.js":
			return 200, `fetch("/internal/refunds/"+id,{method:"DELETE"})`
		case service == "web.archive.org" && strings.HasPrefix(path, "web/"):
			t.Error("asked for " + path)
		case service == "web.archive.org":
			return 200, `[]`
		case path == "collinfo.json":
			return 200, `[{"cdx-api":"https://index.commoncrawl.org/CC-1-index"}]`
		case path == "CC-1-index" && q.Get("url") == "old.acme.test":
			return 200, "{\"url\":\"http://old.acme.test/admin.php?page=1\"}\n{\"url\":\"http://acme.test/other\"}\n"
		}
		return 404, `{"message":"No Captures found"}`
	})
	tl.Box.Spill = tl.Box.Home // as in osm: the jail writes its files there
	out := lookup(tl, "archive", "acme.test").Out
	for _, want := range []string{"5 different addresses on 2 hosts", "\nold.acme.test/backup/site.sql\n", "first:\nacme.test/api/users/{id}/export?format&lang&token\n", "acme.test/reset/{id}\n",
		"/internal/refunds/{id}  DELETE", "Common Crawl did not answer"} {
		if !strings.Contains(out, want) {
			t.Errorf("lacks %q", want)
		}
	}
	for _, no := range []string{"S3cret", "bob@", "logo.png", "evil", "4711"} {
		if strings.Contains(out, no) {
			t.Errorf("says %q", no)
		}
	}
	list := func(q string) string {
		b, _ := os.ReadFile(filepath.Join(tl.Box.Spill, "js", "archive-"+q, "osm-params.txt"))
		return string(b)
	}
	if got, want := list("acme.test"), "https://acme.test/api/users/4712/export?format=1&lang=1&token=1\nhttps://acme.test/find?zq=1&a1=1&a2=1&a3=1&a4=1&a5=1&a6=1&a7=1\n"; got != want {
		t.Errorf("for sqlmap and dalfox: %q, want %q", got, want)
	}
	if !tl.Extra.Recon.Ours("old.acme.test") {
		t.Error("the host isn't in the map")
	}
	delete(down, "index.commoncrawl.org")
	if r := lookup(tl, "archive", "old.acme.test"); !strings.Contains(r.Out, "old.acme.test/admin.php?page") || strings.Contains(r.Out, "acme.test/other") {
		t.Error(r.Out)
	}
	if got := list("old.acme.test"); got != "http://old.acme.test/admin.php?page=1\n" {
		t.Errorf("%q", got)
	}
	// the next conversation, after a look at the hosts: only what answered, there where it answered
	tl.Scope, _ = scope.Parse("*.acme.test")
	tl.Box.Net = true
	tl.Extra.Recon.Record("recon_probe", "look at old.acme.test", "probe", "ok", "old.acme.test: https 200",
		[]recon.Fact{{From: "acme.test", Rel: "subdomain", To: "old.acme.test", Kind: "host", Note: `https 200 "Old"`}})
	os.RemoveAll(filepath.Join(tl.Box.Spill, "js"))
	if r := lookup(tl, "archive", "old.acme.test"); list("old.acme.test") != "https://old.acme.test/admin.php?page=1\n" || !strings.Contains(r.Out, "only on hosts that answered") {
		t.Errorf("%q %s", list("old.acme.test"), r.Out)
	}
	if r := lookup(tl, "archive", "stranger.test"); r.Ran || !strings.Contains(r.Out, "not in the map") {
		t.Error(r.Out)
	}
	down["index.commoncrawl.org"], down["web.archive.org"] = true, true
	if r := lookup(tl, "archive", "new.acme.test"); !strings.Contains(r.Out, "says nothing about the target") {
		t.Error(r.Out)
	}
	if t.Failed() {
		t.Log(out)
	}
}
