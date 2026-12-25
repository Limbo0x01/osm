package recon

import (
	"strings"
	"testing"
	"time"
)

func TestMarks(t *testing.T) {
	m, err := Open(t.TempDir(), "acme.test")
	if err != nil {
		t.Fatal(err)
	}
	host := func(n, note string) Fact {
		return Fact{From: "acme.test", Rel: "subdomain", To: n, Kind: "host", Note: note}
	}
	addr := func(n, ip string) Fact { return Fact{From: n, Rel: "address", To: ip, Kind: "ip"} }
	m.Record("recon_lookup", "dns old.acme.test shop.acme.test idle.acme.test", "dns", "ok",
		"old.acme.test: 192.0.2.1\nshop.acme.test: 192.0.2.1\nidle.acme.test: no address",
		[]Fact{host("old.acme.test", ""), host("shop.acme.test", ""), host("idle.acme.test", ""), addr("old.acme.test", "192.0.2.1"), addr("shop.acme.test", "192.0.2.1"),
			addr("old.acme.test", "192.0.2.2"), addr("shop.acme.test", "192.0.2.2")})
	m.Record("recon_probe", "look at shop.acme.test api.acme.test far.acme.test quiet.acme.test", "probe", "ok",
		"shop.acme.test: https 200 \"Shop\" (nginx/1.18)\napi.acme.test: https 403 (nginx/1.25)\nNo web server on 443 and 80: quiet.acme.test\nNot touched, out of scope: far.acme.test. The user can add them with /scope if the program allows it",
		[]Fact{host("shop.acme.test", `https 200 "Shop" (nginx/1.18)`), host("api.acme.test", "https 403 (nginx/1.25)"), host("far.acme.test", ""), host("quiet.acme.test", "")})
	visit := time.Now()
	time.Sleep(2 * time.Millisecond)
	m.Record("recon_lookup", "dns old.acme.test", "dns", "empty", "old.acme.test: no address", nil)
	m.Record("http_request", "curl -s -i -X GET https://shop.acme.test/", "http_request", "ok", "HTTP/2 200 \n\nhi", []Fact{host("new.acme.test", "")})
	m.Keep("shop.acme.test", "nothing here", "", false)
	m.Keep("api.acme.test", "IDOR", "it ran", true)
	m.Keep("idle.acme.test", "a report that names it is no test", "", false)

	in := func(n string) bool { return n != "far.acme.test" }
	got := m.Marks(visit, in)
	for n, want := range map[string]Mark{
		"shop.acme.test":  Live | InScope | Looked | Tested,
		"api.acme.test":   Live | InScope | Looked | Finding,
		"old.acme.test":   InScope | New | Gone | Dead,
		"idle.acme.test":  InScope | Dead, // it never had an address, so it isn't gone
		"far.acme.test":   Outside,        // named to the probe, which left it alone
		"quiet.acme.test": InScope | Looked | Dead,
		"new.acme.test":   InScope | New,
	} {
		if got[n] != want {
			t.Errorf("%s: %08b, not %08b", n, got[n], want)
		}
	}
	if first := m.Marks(time.Time{}, nil)["new.acme.test"]; first != 0 {
		t.Errorf("without an earlier visit, or a scope: %08b", first)
	}

	m.SetScope(in)
	for _, c := range [][3]string{
		{"shared", "shop.acme.test", "address 192.0.2.1, address 192.0.2.2: old.acme.test"},
		{"shared", "new.acme.test", "aren't known"},
		{"shared", "x.test", "not in the map"},
		{"same_tech", "shop.acme.test", "nginx: api.acme.test (nginx/1.25)"},
		{"same_tech", "", "nginx: shop.acme.test (nginx/1.18), api.acme.test"}, // as the host with the finding
		{"same_tech", "Nginx", "shop.acme.test"},
		{"same_tech", "iis", "no other host"},
		{"untested", "", "none that"},
		{"gone", "", "old.acme.test"},
		{"why", "", "ask is"},
	} {
		if s := m.Ask(c[0], c[1]); !strings.Contains(s, c[2]) {
			t.Errorf("%s %s: %q has no %q", c[0], c[1], s, c[2])
		}
	}
}
