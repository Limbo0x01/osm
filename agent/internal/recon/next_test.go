package recon

import (
	"strings"
	"testing"
)

func TestNextSteps(t *testing.T) {
	m, err := Open(t.TempDir(), "acme.test")
	if err != nil {
		t.Fatal(err)
	}
	in := func(n string) bool { return n != "blog.acme.test" }
	var facts []Fact
	for _, h := range []string{"www", "admin", "blog", "old", "gone"} {
		facts = append(facts, Fact{From: "acme.test", Rel: "subdomain", To: h + ".acme.test", Kind: "host"})
	}
	m.Record("recon_lookup", "subdomains acme.test", "subfinder", "ok", "x", facts)
	m.Record("recon_lookup", "dns gone.acme.test", "dns", "ok", "gone.acme.test: no address", nil)
	for _, h := range []string{"www", "admin", "blog"} {
		m.Record("http_request", "curl -s -i -m 20 -X GET https://"+h+".acme.test/", "http_request", "ok", "HTTP/1.1 200 OK\nServer: nginx/1.18.0\n\n", nil)
	}
	m.Record(Scripts, "https://www.acme.test/app.js", "http_request", "ok", "/api/admin/users\n/api/theme\n/api/orders/:id", nil)
	m.Keep("www.acme.test", "Missing login check: anyone can read alice's private data at GET https://www.acme.test/api/me", "e1", true)
	say := func(ts []Todo) string {
		var s []string
		for _, t := range ts {
			s = append(s, t.Job+" "+t.Name)
		}
		return strings.Join(s, ", ")
	}
	for _, x := range []struct{ kind, name, want string }{
		{"subdomain", "admin.acme.test", "test admin.acme.test, runs admin.acme.test, scripts admin.acme.test"},
		{"subdomain", "old.acme.test", "curl old.acme.test"},
		{"subdomain", "gone.acme.test", ""},
		{"subdomain", "blog.acme.test", "known blog.acme.test"},
		{"subdomain", "www.acme.test", "report www.acme.test, test www.acme.test, runs www.acme.test, access https://www.acme.test/api/admin/users"},
		{"security_finding", "Missing login check: anyone can read alice's private data at GET https://www.acme.test/api/me", "report www.acme.test, prove www.acme.test"},
		{"url", "https://www.acme.test/api/theme", "curl https://www.acme.test/api/theme"},
		{"url", "https://www.acme.test/api/admin/users", "access https://www.acme.test/api/admin/users"},
		{"url", "https://admin.acme.test/", "test https://admin.acme.test/"},
		{"url", "https://old.acme.test", "curl https://old.acme.test"},
		{"port", "admin.acme.test:443", "test admin.acme.test:443"},
		{"technology", "nginx", ""},
	} {
		if got := say(m.Next(x.kind, x.name, in, 4)); !strings.HasPrefix(got, x.want) || x.want == "" && strings.Contains(got, "test ") {
			t.Errorf("%s %s: %s", x.kind, x.name, got)
		}
	}
	all := say(m.Next("", "", in, 6))
	if !strings.HasPrefix(all, "test admin.acme.test, access https://www.acme.test/api/admin/users, lead ") || strings.Contains(all, "test blog") || strings.Contains(all, "test gone") {
		t.Error(all)
	}
}
