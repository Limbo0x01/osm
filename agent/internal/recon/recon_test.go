package recon

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func open(t *testing.T, target string) *Map {
	t.Helper()
	m, err := Open(t.TempDir(), target)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func (m *Map) find(do, about string) *Lead {
	for _, l := range m.Leads {
		if l.Do == do && l.About == about {
			return l
		}
	}
	return nil
}

func TestNames(t *testing.T) {
	for in, want := range map[string][2]string{
		"as64500": {"AS64500", "asn"}, "AS 64500": {"AS64500", "asn"}, "*.Dev.Acme.test.": {"dev.acme.test", "host"}, "acme.co.uk": {"acme.co.uk", "domain"},
		"203.0.113.9": {"203.0.113.9", "ip"}, "203.0.113.9/24": {"203.0.113.0/24", "range"}, "Acme Corp": {"acme corp", ""}, "a;b.test": {"a;b.test", ""},
	} {
		if n, k := Normal(in); n != want[0] || k != want[1] {
			t.Errorf("%q: %q %q", in, n, k)
		}
	}
	if got := Names(`see https://VPN.acme.test/x, config.json and app.min.js; a@mail.acme.test`); strings.Join(got, " ") != "vpn.acme.test mail.acme.test" {
		t.Error(got)
	}
	if !Alike("T-MOBILE-AS21928 T-Mobile USA, Inc.", "tmobile.test") || Alike("STRIPE Stripe, Inc.", "ripe") || Alike("ACME Inc", "Other Inc") {
		t.Error("Alike")
	}
}

// The State Department's path: no network under the domain's name, but the mail server sits in one that carries it.
func TestMailServersNetworkOpensTheCompanysOwnSpace(t *testing.T) {
	m := open(t, "acme.test")
	m.Record("recon_lookup", "dns acme.test", "dns", "ok", "x", []Fact{
		{From: "acme.test", Rel: "address", To: "198.51.100.1", Kind: "ip"},
		{From: "198.51.100.1", Rel: "in network", To: "AS64501", Kind: "asn", Note: "AMAZON-02 Amazon.com, Inc."},
		{From: "acme.test", Rel: "mail server", To: "mx.acme.test", Kind: "host"},
		{From: "mx.acme.test", Rel: "address", To: "203.0.113.5", Kind: "ip"},
		{From: "203.0.113.5", Rel: "in network", To: "AS64500", Kind: "asn", Note: "ACME-NET Department of Acme"},
	})
	if a, _ := m.Get("AS64501"); a.Own != No {
		t.Errorf("the cloud: %+v", a)
	}
	if a, _ := m.Get("AS64500"); a.Own != Yes || m.find("related", "AS64500") == nil || m.find("ranges", "AS64500") == nil {
		t.Errorf("its own network: %+v", a)
	}
	// T-Mobile's path: the sister network has another brand, so look for the company behind it
	m.Record("recon_lookup", "related AS64500", "related", "ok", "x", []Fact{{From: "AS64500", Rel: "same organisation as", To: "AS64502", Kind: "asn", Note: "CLEARWAVE Department of"}})
	if l := m.find("judge", "AS64502"); l == nil || !l.Guess || !strings.Contains(l.Why, "CLEARWAVE") {
		t.Errorf("%+v", l)
	}
	m.Record("recon_lookup", "ranges AS64500", "ranges", "ok", "x", []Fact{{From: "AS64500", Rel: "announces", To: "203.0.113.0/24", Kind: "range"}})
	if !m.Holds("203.0.113.77") || m.Holds("198.51.100.1") || m.find("ports", "203.0.113.0/24") == nil {
		t.Error("range")
	}
}

// Answers come in any order: what was asked before the network was known to be theirs counts, and isn't asked again.
func TestAnswersBeforeTheVerdict(t *testing.T) {
	m := open(t, "acme.test")
	m.Record("recon_lookup", "ranges AS64500", "ranges", "ok", "x", []Fact{{From: "AS64500", Rel: "announces", To: "203.0.113.0/24", Kind: "range"}, {To: "AS64500", Kind: "asn", Note: "NMG-AS Northern Group"}})
	if m.find("judge", "203.0.113.0/24") != nil || m.Holds("203.0.113.5") {
		t.Error("a range has no owner of its own")
	}
	if err := m.Judge(m.find("judge", "AS64500").ID, "yes", "xxxxxx", ""); err == nil {
		t.Error("no proof")
	}
	m.own(m.idx["AS64500"], Yes, "test")
	if !m.Holds("203.0.113.5") || m.find("ranges", "AS64500").State != "done" || m.find("related", "AS64500").State != "open" {
		t.Error(m.View(3000))
	}
}

func TestStrangersOpenNothing(t *testing.T) {
	m := open(t, "acme.test")
	m.Record("recon_lookup", "certs acme.test", "certs", "ok", "x", []Fact{
		{From: "acme.test", Rel: "shares a certificate with", To: "customer.test", Kind: "domain"}, {From: "customer.test", Rel: "subdomain", To: "jira.customer.test", Kind: "host"}})
	if m.find("certs", "customer.test") != nil || m.find("dns", "jira.customer.test") != nil || m.Ours("jira.customer.test") {
		t.Fatal("a stranger was followed")
	}
	l := m.find("judge", "customer.test")
	if l == nil {
		t.Fatal("nobody asks whose it is")
	}
	// the same Microsoft tenant settles it, and then it is followed, with the names that came before
	m.Record("recon_lookup", "tenant acme.test", "tenant", "ok", "x", []Fact{{From: "acme.test", Rel: "tenant", To: "t-1", Kind: "tenant"}})
	m.Record("recon_lookup", "tenant customer.test", "tenant", "ok", "x", []Fact{{From: "customer.test", Rel: "tenant", To: "t-1", Kind: "tenant"}})
	if a, _ := m.Get("customer.test"); a.Own != Yes || l.State != "yes" || m.find("certs", "customer.test") == nil || m.find("dns", "jira.customer.test") == nil {
		t.Errorf("%+v %+v", a, l)
	}
}

func TestVerdictsNeedAProofNobodyTyped(t *testing.T) {
	m := open(t, "acme.test")
	m.Record("recon_lookup", "certs acme.test", "certs", "ok", "Other domains on the same certificates: acmepay.test acme.test", []Fact{{From: "acme.test", Rel: "shares a certificate with", To: "acmepay.test", Kind: "domain"}})
	m.Record("run_shell", "echo registrant: Acme Corporation Ltd", "run_shell", "ok", "registrant: Acme Corporation Ltd", nil)
	m.Record("recon_lookup", "dns acmepay.test", "dns", "ok", "acmepay.test: 198.51.100.9 (AS64501 AMAZON-02)\n  NS ns1.acme.test", nil)
	id := m.find("judge", "acmepay.test").ID
	for _, p := range []string{"", "Acme", "registrant: Acme Corporation Ltd", "NS ns1.other.test", // not there, or typed
		"Other domains on the same certificates: acmepay.test acme.test", // the sign that raised the question
		"acmepay.test: 198.51.100.9 (AS64501 AMAZON-02)"} {               // real, but ties it to nobody
		if err := m.Judge(id, "yes", p, ""); err == nil {
			t.Errorf("accepted %q", p)
		}
	}
	if err := m.Judge(id, "no", "", " "); err == nil {
		t.Error("no without a reason")
	}
	if err := m.Judge(m.find("certs", "acme.test").ID, "yes", "NS ns1.acme.test", ""); err == nil {
		t.Error("a thing to do is no claim")
	}
	if err := m.Judge(id, "yes", "NS  ns1.acme.test", ""); err != nil || !m.Ours("vpn.acmepay.test") {
		t.Error(err)
	}
}

func TestOddAndLonelyNamesComeFirst(t *testing.T) {
	m := open(t, "acme.test")
	host := func(n string) Fact {
		return Fact{From: "acme.test", Rel: "subdomain", To: n + ".acme.test", Kind: "host"}
	}
	m.Record("recon_lookup", "subdomains acme.test", "subdomains", "ok", "x", []Fact{host("www"), host("shop"), host("jira")})
	m.Close("subdomains", "acme.test", "ok", "", 1)
	m.Record("recon_lookup", "github acme.test", "github", "ok", "x", []Fact{host("partnerhub"), host("shop")})
	score := func(n string) int { a, _ := m.Get(n + ".acme.test"); s, _ := m.interest(&a); return s }
	if !(score("jira") > score("partnerhub") && score("partnerhub") > score("shop") && score("shop") > score("www")) {
		t.Error(score("jira"), score("partnerhub"), score("shop"), score("www"))
	}
}

func TestSeriesSuggestNames(t *testing.T) {
	m := open(t, "acme.test")
	var fs []Fact
	for _, n := range []string{"api01", "api03", "shop", "shop-dev", "pay"} {
		fs = append(fs, Fact{To: n + ".acme.test", Kind: "host"})
	}
	m.Record("recon_lookup", "subdomains acme.test", "subdomains", "ok", "x", fs)
	var got []string
	for _, l := range m.Leads {
		if strings.Contains(l.Why, "series") {
			got = strings.Fields(l.About)
		}
	}
	for _, n := range []string{"api02.acme.test", "api04.acme.test", "pay-dev.acme.test"} {
		if !slices.Contains(got, n) {
			t.Error(n, got)
		}
	}
	if slices.Contains(got, "shop-dev.acme.test") || slices.Contains(got, "shop-dev-dev.acme.test") {
		t.Error(got)
	}
}

func TestTheMapGoesOnLater(t *testing.T) {
	dir := t.TempDir()
	m, _ := Open(dir, "https.acme.test")
	if m.find("certs", "acme.test") == nil {
		t.Fatal("a host opens its domain")
	}
	m, _ = Open(dir, "acme.test")
	s, fresh := m.Record("recon_lookup", "certs acme.test", "certs", "ok", "x", []Fact{{From: "acme.test", Rel: "certificate names", To: "a.acme.test", Kind: "host"}})
	_, again := m.Record("recon_lookup", "subdomains acme.test", "subdomains", "ok", "y", []Fact{{From: "acme.test", Rel: "certificate names", To: "a.acme.test", Kind: "host"}})
	m.Close("certs", "acme.test", "ok", "x", s)
	m.Close("subdomains", "acme.test", "failed", "down", s+1)
	if len(fresh) != 1 || len(again) != 0 || len(m.Links) != 1 {
		t.Errorf("duplicates: %v %v %v", fresh, again, m.Links)
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	n, err := Open(dir, "acme.test")
	if err != nil || len(n.Assets) != len(m.Assets) || len(n.Leads) != len(m.Leads) || n.find("certs", "acme.test").State != "done" {
		t.Fatal(err, n)
	}
	if a, _ := n.Get("a.acme.test"); len(a.Sources) != 2 {
		t.Error(a)
	}
	if v := n.View(3000); !strings.Contains(v, "didn't answer") || !strings.Contains(v, "subdomains acme.test") {
		t.Error("a source that was down must not look like an empty answer:", v)
	}
	if st, _ := os.Stat(n.File()); st.Mode().Perm() != 0o600 {
		t.Error(st.Mode())
	}
	m.Steps[0].Time = time.Now().Add(-8 * 24 * time.Hour)
	m.Save()
	if n, _ = Open(dir, "acme.test"); n.find("certs", "acme.test").State != "open" {
		t.Error("after a week the logs may hold something new")
	}
	os.WriteFile(n.File(), []byte("{"), 0o600)
	if _, err := Open(dir, "acme.test"); err == nil {
		t.Error("a broken map must not be written over")
	}
}

func TestListsCloseBitByBit(t *testing.T) {
	m := open(t, "acme.test")
	l := m.lead(Lead{Do: "dns", About: "a.acme.test b.acme.test", Why: "x"})
	m.Close("dns", "a.acme.test", "ok", "", 1)
	if l.State != "open" || l.About != "b.acme.test" {
		t.Error(l)
	}
	m.Close("dns", "c.acme.test b.acme.test", "ok", "", 2)
	if l.State != "done" {
		t.Error(l)
	}
}

func TestANetworkUnderTheGroupsName(t *testing.T) {
	m := open(t, "acme.test")
	m.Record("recon_lookup", "dns acme.test", "dns", "ok", "x", []Fact{
		{From: "mx.acme.test", Rel: "address", To: "203.0.113.5", Kind: "ip"}, {From: "203.0.113.5", Rel: "in network", To: "AS64500", Kind: "asn", Note: "NORTHERN-AS Northern Holding"},
		{From: "shop.acme.test", Rel: "address", To: "203.0.114.5", Kind: "ip"}, {From: "203.0.114.5", Rel: "in network", To: "AS64503", Kind: "asn", Note: "SMALLHOST Small Hosting"},
		{From: "acme.test", Rel: "mail sender", To: "northerngroup.test", Kind: "domain"}})
	if m.Ours("AS64500") || m.interestOf("acme.test") > 40 {
		t.Fatal("too early")
	}
	m.own(m.idx["northerngroup.test"], Yes, "test")
	if !m.Ours("AS64500") || m.Ours("AS64503") {
		t.Error(m.View(3000))
	}
}

func (m *Map) interestOf(n string) int { s, _ := m.interest(m.idx[n]); return s }

func TestListsForOtherPrograms(t *testing.T) {
	m, _ := Open(t.TempDir(), "acme.test")
	m.InScope = func(h string) bool { return h == "a.acme.test" || h == "9.9.9.9" }
	m.Record("recon_lookup", "dns", "dns", "ok", "x", []Fact{
		{To: "a.acme.test", Kind: "host"}, {From: "a.acme.test", Rel: "address", To: "9.9.9.9", Kind: "ip"},
		{To: "b.acme.test", Kind: "host", Note: "https 200 \"Other\""}, {From: "b.acme.test", Rel: "address", To: "9.9.9.8", Kind: "ip"},
		{To: "stranger.test", Kind: "domain"}})
	m.Record("recon_probe", "x", "recon_probe", "ok", "x", []Fact{{To: "a.acme.test", Kind: "host", Note: "https 200 \"Acme\""}, {To: "a.acme.test", Kind: "host", Note: ":8443 http 401"}})
	m.Record("recon_ports", "x", "recon_ports", "ok", "x", []Fact{{To: "a.acme.test", Kind: "host", Note: OpenPorts + "22 ssh OpenSSH 9.6 (protocol 2.0), 8443 http nginx"}})
	got := fmt.Sprint(m.Lists())
	want := "map[names:[acme.test a.acme.test b.acme.test] ports:[a.acme.test:22 a.acme.test:8443] targets:[a.acme.test] urls:[https://a.acme.test/ http://a.acme.test:8443/]]" // nothing outside of the scope to send to
	if got != want {
		t.Errorf("%s\nwant %s", got, want)
	}
}
