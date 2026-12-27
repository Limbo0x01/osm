package tools

import (
	"net/url"
	"strings"
	"testing"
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
	out := lookup(tl, "archive", "acme.test").Out
	for _, want := range []string{"4 different addresses on 2 hosts", "\nold.acme.test/backup/site.sql\n", "first:\nacme.test/api/users/{id}/export?format&lang&token\n", "acme.test/reset/{id}\n",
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
	if !tl.Extra.Recon.Ours("old.acme.test") {
		t.Error("the host isn't in the map")
	}
	delete(down, "index.commoncrawl.org")
	if r := lookup(tl, "archive", "old.acme.test"); !strings.Contains(r.Out, "old.acme.test/admin.php?page") || strings.Contains(r.Out, "acme.test/other") {
		t.Error(r.Out)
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
