package tools

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"

	"osm/internal/recon"
	"osm/internal/scope"
)

// world stands in for the public services: path (without the query's order) -> answer, 404 for the rest.
func world(t *testing.T, target string, f func(service, path string, q url.Values, body string) (int, string)) *Tools {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		service, path, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
		b, _ := io.ReadAll(r.Body)
		code, out := f(service, path, r.URL.Query(), string(b))
		w.WriteHeader(code)
		io.WriteString(w, out)
	}))
	t.Cleanup(srv.Close)
	tl := newFiles(t)
	tl.Extra = &Extra{ReconDir: t.TempDir(), ReconBase: srv.URL}
	if err := tl.Extra.OpenRecon(target); err != nil {
		t.Fatal(err)
	}
	tl.load(context.Background(), "recon")
	return tl
}

func lookup(tl *Tools, source, about string) Result {
	return call(tl, "recon_lookup", map[string]string{"source": source, "about": about})
}

func dnsAnswer(q url.Values, zone map[string]string) (int, string) {
	v, ok := zone[q.Get("name")+" "+q.Get("type")]
	if !ok {
		for k := range zone {
			if strings.HasPrefix(k, q.Get("name")+" ") {
				return 200, `{"Status":0}`
			}
		}
		if v, ok = zone["* "+q.Get("type")]; !ok {
			return 200, `{"Status":3}`
		}
	}
	return 200, fmt.Sprintf(`{"Status":0,"Answer":[{"name":"x","type":%d,"data":%q}]}`, rrTypes[q.Get("type")], v)
}

func TestLookupsReadTheServicesAnswers(t *testing.T) {
	tl := world(t, "acme.test", func(service, path string, q url.Values, body string) (int, string) {
		switch {
		case service == "cloudflare-dns.com":
			return dnsAnswer(q, map[string]string{"acme.test A": "8.8.4.4", "acme.test MX": "10 mx.acme.test.", "mx.acme.test A": "9.9.9.9", "db.acme.test A": "10.1.2.3",
				"acme.test TXT": "v=spf1 include:mail.acmegroup.test -all"})
		case service == "stat.ripe.net" && strings.Contains(path, "prefix-overview"):
			if q.Get("resource") == "9.9.9.9" {
				return 200, `{"data":{"resource":"9.9.9.0/24","asns":[{"asn":64500,"holder":"ACME-NET Acme Corporation"}]}}`
			}
			return 200, `{"data":{"resource":"8.8.4.0/24","asns":[{"asn":64501,"holder":"AMAZON-02"}]}}`
		case service == "stat.ripe.net":
			return 200, `{"data":{"prefixes":[{"prefix":"9.9.9.128/25"},{"prefix":"9.9.9.0/24"},{"prefix":"2001:db8::/32"}]}}`
		case service == "api.asrank.caida.org" && strings.Contains(body, "asns(name"):
			return 200, `{"data":{"asns":{"totalCount":2,"edges":[{"node":{"asn":"64500","asnName":"ACME-NET","organization":{"orgName":"Acme Corporation"}}},{"node":{"asn":"7","asnName":"PLACME-AS","organization":{"orgName":"Placmetal"}}}]},"organizations":{"edges":[]}}}`
		case service == "api.asrank.caida.org":
			return 200, `{"data":{"asn":{"asn":"64500","asnName":"ACME-NET","organization":{"orgName":"Acme Corporation","members":{"asns":{"edges":[{"node":{"asn":"64500","asnName":"ACME-NET"}},{"node":{"asn":"64502","asnName":"CLEARWAVE"}}]}}}}}}`
		case service == "crt.sh":
			return 200, `[{"common_name":"acme.test","name_value":"*.acme.test\nlegacy.acme.test","not_after":"2020-01-01T00:00:00"},{"common_name":"acme.test","name_value":"acme.test\npay.acmepay.test","not_after":"2099-01-01T00:00:00"}]`
		case service == "login.microsoftonline.com" && strings.HasPrefix(path, "acme"):
			return 200, `{"issuer":"https://login.microsoftonline.com/72f988bf-86f1-41af-91ab-2d7cd011db47/v2.0"}`
		case service == "login.microsoftonline.com" && strings.HasPrefix(path, "getuserrealm"):
			return 200, `{"FederationBrandName":"Acme"}`
		case service == "login.microsoftonline.com":
			return 400, `{"error":"invalid_tenant"}`
		case service == "internetdb.shodan.io" && path == "9.9.9.9":
			return 200, `{"ports":[25,8443],"hostnames":["fw.acme.test"],"cpes":[],"vulns":["CVE-1"]}`
		}
		return 404, `{"detail":"No information available"}`
	})
	m := tl.Extra.Recon
	for _, x := range [][3]string{ // source, about, in the answer
		{"dns", "acme.test", "mail server mx.acme.test: 9.9.9.9 (AS64500 ACME-NET Acme Corporation)"},
		{"asn", "Acme", "AS64500 ACME-NET Acme Corporation\n(1 more only hold the letters"},
		{"related", "as64500", "AS64502 CLEARWAVE"},
		{"ranges", "AS64500", "2 ranges: 9.9.9.0/24 2001:db8::/32"},
		{"certs", "acme.test", "legacy.acme.test"},
		{"tenant", "acme.test", `72f988bf-86f1-41af-91ab-2d7cd011db47, which calls itself "Acme"`},
		{"tenant", "acmepay.test", "same tenant as acme.test"},
		{"ports", "mx.acme.test", "9.9.9.9 (mx.acme.test): ports 25, 8443; 1 CVEs by version alone, unchecked; names fw.acme.test"},
	} {
		if r := lookup(tl, x[0], x[1]); !strings.Contains(r.Out, x[2]) || !r.Ran {
			t.Errorf("%s %s: %s", x[0], x[1], r.Out)
		}
	}
	for _, n := range []string{"AS64500", "AS64502", "9.9.9.0/24", "legacy.acme.test", "acmepay.test"} {
		if !m.Ours(n) {
			a, _ := m.Get(n)
			t.Errorf("%s: %+v", n, a)
		}
	}
	if a, _ := m.Get("AS64501"); a.Own != recon.No {
		t.Errorf("%+v", a)
	}
	if a, _ := m.Get("acmegroup.test"); a.Own != recon.Maybe {
		t.Errorf("%+v", a)
	}
	if !strings.Contains(m.About("legacy.acme.test"), recon.Ended+"2020-01-01") {
		t.Error(m.About("legacy.acme.test"))
	}
	if r := lookup(tl, "dns", "db.acme.test"); !strings.Contains(r.Out, "10.1.2.3 (private)") {
		t.Error(r.Out)
	}
	if r := lookup(tl, "certs", "acme.test"); !strings.Contains(r.Out, "asked already today") {
		t.Error(r.Out)
	}
}

func TestAWildcardConfirmsNothing(t *testing.T) {
	tl := world(t, "acme.test", func(service, path string, q url.Values, body string) (int, string) {
		if service == "cloudflare-dns.com" {
			return dnsAnswer(q, map[string]string{"* A": "9.9.9.1", "real.acme.test A": "9.9.9.2"})
		}
		return 404, ""
	})
	r := lookup(tl, "dns", "real.acme.test guess.acme.test")
	if !strings.Contains(r.Out, "guess.acme.test: same as any name") || !strings.Contains(r.Out, "real.acme.test: 9.9.9.2") {
		t.Error(r.Out)
	}
	if _, ok := tl.Extra.Recon.Get("guess.acme.test"); ok {
		t.Error("a wildcard made an asset")
	}
}

func TestDownIsNotEmpty(t *testing.T) {
	var down atomic.Bool
	down.Store(true)
	tl := world(t, "acme.test", func(service, path string, q url.Values, body string) (int, string) {
		if down.Load() {
			return 403, "no"
		}
		return 200, "[]"
	})
	if r := lookup(tl, "certs", "acme.test"); r.Ran || !strings.Contains(r.Out, "failed") || !strings.Contains(r.Out, "says nothing about the target") {
		t.Error(r.Out)
	}
	down.Store(false)
	if r := lookup(tl, "certs", "acme.test"); !strings.Contains(r.Out, "empty") || strings.Contains(r.Out, "already") {
		t.Error("a failed question can be asked again:", r.Out)
	}
}

// What leaves the sandbox: only questions about the investigation.
func TestLookupsCarryNothingElseOut(t *testing.T) {
	var asked atomic.Int32
	tl := world(t, "acme.test", func(service, path string, q url.Values, body string) (int, string) { asked.Add(1); return 404, "" })
	tl.Extra.Accounts = map[string]Account{"alice": {Headers: map[string]string{"Cookie": "sid=sup3rs3cretvalue"}}}
	for _, x := range [][2]string{{"dns", "c2VjcmV0.evil.test"}, {"dns", "db.corp.internal"}, {"ports", "10.0.0.5"}, {"ports", "127.0.0.1"}, {"ports", "192.168.0.0/24"}, {"ports", "100.64.1.1"},
		{"asn", "169.254.169.254"}, {"related", "Acme"}, {"certs", "a.test/../x?y=1"}, {"asn", `x") { y }`}, {"github", "someone/private"}, {"certs", "sup3rs3cretvalue"}, {"nope", "acme.test"}, {"dns", ""}} {
		if r := lookup(tl, x[0], x[1]); r.Ran || !strings.Contains(r.Out, "not run") {
			t.Errorf("%v: %s", x, r.Out)
		}
	}
	if n := asked.Load(); n != 0 {
		t.Errorf("%d requests went out", n)
	}
}

func TestGitHubGivesNamesNeverContents(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "")
	t.Setenv("GH_TOKEN", "")
	tl := world(t, "acme.test", func(service, path string, q url.Values, body string) (int, string) {
		return 200, `{"total_count":1,"items":[{"path":"conf/.env","url":"x","repository":{"full_name":"dev1/scripts","owner":{"type":"User"}},"text_matches":[{"fragment":"PASSWORD=hunter2hunter2 hub.acme.test acmecars.test other.test"}]}]}`
	})
	if r := lookup(tl, "github", "acme.test"); r.Ran || !strings.Contains(r.Out, "https://github.com/search?type=code") {
		t.Error(r.Out)
	}
	t.Setenv("GITHUB_TOKEN", "tok")
	r := lookup(tl, "github", "acme.test")
	if strings.Contains(r.Out, "hunter2") || !strings.Contains(r.Out, "dev1/scripts (personal) conf/.env [a kind of file that holds secrets") || !strings.Contains(r.Out, "github dev1/scripts") {
		t.Error(r.Out)
	}
	if !tl.Extra.Recon.Ours("hub.acme.test") {
		t.Error("hub")
	}
	if _, ok := tl.Extra.Recon.Get("other.test"); ok {
		t.Error("a stranger from a search result")
	}
}

func TestSubdomainsFromEveryTool(t *testing.T) {
	bin := t.TempDir()
	tool := func(name, script string) {
		os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+script+"\n"), 0o755)
	}
	tool("subfinder", "echo a.acme.test; echo evil.test")
	tool("bbot", "echo A.acme.test; echo dev.acme.test; echo 'key k3y refused' >&2; exit 1") // what it found counts all the same
	tool("amass", "echo 'acme.test (FQDN) --> mx_record --> mx.acme.test (FQDN)'; echo 'acme.test (FQDN) --> ns_record --> ns.other.test (FQDN)'")
	t.Setenv("PATH", bin+":/usr/bin:/bin")
	conf := t.TempDir()
	os.MkdirAll(filepath.Join(conf, "subfinder"), 0o755)
	os.WriteFile(filepath.Join(conf, "subfinder", "provider-config.yaml"), []byte("chaos: []\ngithub:\n  - k3y\nshodan:\n    - k3y\n"), 0o600)
	t.Setenv("XDG_CONFIG_HOME", conf)
	ask := func() string {
		return lookup(world(t, "acme.test", func(string, string, url.Values, string) (int, string) { return 404, "" }), "subdomains", "www.acme.test").Out
	}
	out := ask()
	for _, w := range []string{"3 subdomains of acme.test: subfinder 1 (0 only there), bbot 2 (1 only there), amass 1 (1 only there)", "no key for chaos,", "\ndev.acme.test "} { // the one worth a look first
		if !strings.Contains(out, w) {
			t.Errorf("no %q in %s", w, out)
		}
	}
	if strings.Contains(out, "k3y") || strings.Contains(out, "other.test") || strings.Contains(out, "evil") {
		t.Error(out)
	}
	os.Remove(filepath.Join(bin, "amass"))
	tool("bbot", "exit 1")
	if out := ask(); !strings.Contains(out, "not installed, so names are missing: amass") || !strings.Contains(out, "did not run through: bbot") || !strings.Contains(out, "a.acme.test") {
		t.Error(out)
	}
	tool("subfinder", "exit 1")
	if out := ask(); !strings.Contains(out, "failed") {
		t.Error("nothing ran, and it says so:", out)
	}
}

func TestPortsStayInScopeAndNameServices(t *testing.T) {
	needNet(t)
	if _, err := exec.LookPath("nmap"); err != nil {
		t.Skip("no nmap")
	}
	l, err := net.Listen("tcp", "127.0.0.1:8888") // one of the usual ports
	if err != nil {
		t.Skip(err)
	}
	go http.Serve(l, http.NotFoundHandler())
	defer l.Close()
	tl := newTools(t, true)
	tl.Extra = &Extra{ReconDir: t.TempDir(), Rate: 40} // the 100 usual ports
	tl.Extra.OpenRecon("acme.test")
	tl.load(context.Background(), "recon")
	scan := func(s string) Result { return call(tl, "recon_ports", map[string]string{"targets": s}) }
	if r := scan("127.0.0.1"); !strings.Contains(r.Out, "127.0.0.1 (127.0.0.1): ") || !strings.Contains(r.Out, "8888 http") || !strings.Contains(r.Out, "probe 127.0.0.1:8888") {
		t.Error(r.Out)
	}
	if r := call(tl, "run_shell", map[string]string{"command": "cat ~/recon-ports.txt; grep -c . ~/words.txt"}); !strings.Contains(r.Out, "127.0.0.1:8888") || !strings.Contains(r.Out, "630") {
		t.Error("a command must find the lists:", r.Out)
	}
	for _, s := range []string{"8.8.8.8", "127.0.0.1 8.8.8.8", "", "127.0.0.1;id", "127.0.0.0/24", "127.0.0.1:80", "::1", "-oX", "a b c d e f g h i"} {
		if r := scan(s); r.Ran {
			t.Errorf("%q ran: %s", s, r.Out)
		}
	}
	tl.Plan = true
	if r := scan("127.0.0.1"); r.Blocked != "plan mode" {
		t.Error("a read-only hunt scanned ports:", r.Out)
	}
}

func TestOpenPorts(t *testing.T) {
	ports, at := openPorts("osm-ip 9.9.9.9 vpn.acme.test\nosm-open 9.9.9.9:8443\nosm-open 9.9.9.9:22\n" +
		"Host: 9.9.9.9 ()\tPorts: 22/open/tcp//ssh//OpenSSH 9.6 (protocol 2.0)/, 8443/open/tcp//ssl|http//nginx/\tIgnored State: closed\n")
	if got := fmt.Sprint(at["vpn.acme.test"], ports["9.9.9.9"]); got != "9.9.9.9[22 ssh OpenSSH 9.6 (protocol 2.0) 8443 ssl/http nginx]" {
		t.Error(got)
	}
}

func TestProbeStaysInScopeAndSorts(t *testing.T) {
	needNet(t)
	page := "<title>Log in - Jira</title><input type=password>"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Program") != "h1" {
			t.Error("the program's header is missing")
		}
		io.WriteString(w, page)
	}))
	defer srv.Close()
	tl := newTools(t, true)
	tl.Extra = &Extra{ReconDir: t.TempDir(), Headers: map[string]string{"X-Program": "h1"}}
	tl.Extra.OpenRecon("acme.test")
	tl.load(context.Background(), "recon")
	probe := func(s string) Result { return call(tl, "recon_probe", map[string]string{"targets": s}) }
	at := strings.TrimPrefix(srv.URL, "https://")
	r := probe(at + " 8.8.8.8")
	for _, w := range []string{"https 200", `"Log in - Jira"`, "[panel, login]", "certificate names: example.com", "Not touched, out of scope: 8.8.8.8"} { // httptest's own certificate
		if !strings.Contains(r.Out, w) {
			t.Errorf("no %q in %s", w, r.Out)
		}
	}
	if _, err := Browser(); err == nil {
		png, _ := os.ReadFile(filepath.Join(tl.Extra.Recon.Shots(), strings.ReplaceAll(at, ":", "_")+".png"))
		md, _ := os.ReadFile(strings.TrimSuffix(tl.Extra.Recon.File(), ".json") + ".md")
		if !strings.HasPrefix(string(png), "\x89PNG") || !strings.Contains(r.Out, "1 screenshots") || !strings.Contains(string(md), "![](<acme.test-shots/") {
			t.Errorf("no screenshot: %s", r.Out)
		}
	}
	if r := probe("8.8.8.8"); r.Blocked == "" {
		t.Error(r)
	}
	for _, s := range []string{"127.0.0.0/8", "", "127.0.0.1:99999", "127.0.0.1;id"} {
		if r := probe(s); r.Ran {
			t.Errorf("%q ran: %s", s, r.Out)
		}
	}
	if r := probe("127.0.0.1:1"); !strings.Contains(r.Out, "No web server") {
		t.Error(r.Out)
	}
	tl.Box.Net = false
	if r := probe(at); r.Ran {
		t.Error("ran without a network")
	}
}

func TestSignsOfAPage(t *testing.T) {
	for page, want := range map[string]string{
		"HTTP/1.1 302 Found\r\nLocation: https://acme.okta.com/x\r\n\r\n":    "identity provider",
		"HTTP/1.1 200 OK\r\n\r\n<title>Index of /backup</title>":             "listing",
		"HTTP/1.1 200 OK\r\n\r\n<h1>Welcome to nginx!</h1>":                  "default page",
		"HTTP/1.1 200 OK\r\n\r\n<font size=2>x</font> &copy; 2009 Acme":      "old",
		"HTTP/1.1 200 OK\r\n\r\n<title>Acme</title> &copy; 2009 - 2099 Acme": "",
		"HTTP/1.1 503 Service Unavailable\r\n\r\nx":                          "error",
	} {
		if got := strings.Join(signsOf(page), ","); got != want {
			t.Errorf("%q: %q, want %q", page, got, want)
		}
	}
}

func TestAWishForReconOpensTheMap(t *testing.T) {
	tl := newFiles(t)
	tl.Extra = &Extra{ReconDir: t.TempDir()}
	for _, s := range []string{"read recon.txt", "do recon on 10.0.0.5", "do recon on box.htb", "fix acme.test/login", "count the lines of ~/recon-names.txt for acme.test"} {
		if how := tl.Offer(context.Background(), s); how != "" || tl.Extra.Recon != nil {
			t.Errorf("%q: %q", s, how)
		}
	}
	how := tl.Offer(context.Background(), "map the attack surface of www.acme.test")
	if !strings.Contains(how, "recon_lookup") || !strings.Contains(how, "certs acme.test") || !tl.Loaded("recon_probe") {
		t.Error(how)
	}
	if again := tl.Offer(context.Background(), "go on with the recon"); strings.Contains(again, "Work in rounds") || !strings.Contains(again, "Open leads") {
		t.Error(again)
	}
}

// A claim can bring its proof along; with a bad one it is noted and stays open.
func TestAClaimAndItsProofInOneCall(t *testing.T) {
	tl := newFiles(t)
	tl.Extra = &Extra{ReconDir: t.TempDir()}
	tl.Offer(context.Background(), "map the attack surface of acme.test")
	tl.Extra.Recon.Record("recon_lookup", "dns acme.test", "dns", "empty", "acme.test: no address", nil)
	for _, tc := range [][2]string{{"acme.test: no address", "noted as #N and closed"}, {"acme.test has no address", "noted as #N, still open: no recorded answer holds that text"}} {
		r := call(tl, "recon_note", map[string]string{"claim": "nothing answers there: " + tc[0], "about": "acme.test", "verdict": "yes", "proof": tc[0]})
		out := regexp.MustCompile(`#\d+`).ReplaceAllString(r.Out, "#N")
		if !strings.HasPrefix(out, tc[1]) {
			t.Errorf("%q: %s", tc[0], out)
		}
	}
}

// A site where any name resolves and a bot check answers, as a real run met it: what exists is told by page and
// certificate, and the rest is one line and no leads.
func TestNamesBehindAWildcardAndABotCheck(t *testing.T) {
	needNet(t)
	tl := world(t, "acme.test", func(service, path string, q url.Values, body string) (int, string) {
		if service == "cloudflare-dns.com" {
			return dnsAnswer(q, map[string]string{"* A": "9.9.9.1"})
		}
		return 404, ""
	})
	tl.Box.Net = true
	tl.Scope, _ = scope.Parse("*.acme.test")
	var n atomic.Int32 // looks run side by side
	tl.look = func(h string) string {
		n.Add(1)
		cert, page := "DNS:acme.test, DNS:*.acme.test", fmt.Sprintf("HTTP/2 403\r\nserver: cloudflare\r\n\r\n<title>Captcha Challenge</title>ray %d", n.Load())
		if h == "help.acme.test" {
			cert, page = "DNS:help.acme.test", "HTTP/2 200\r\nserver: x\r\n\r\n<title>Help</title>"
		}
		return cert + "\nosm-probe https\n" + page
	}
	m := tl.Extra.Recon
	var fs []recon.Fact
	for _, h := range []string{"www", "admin", "citrix", "help"} {
		fs = append(fs, recon.Fact{From: "acme.test", Rel: "subdomain", To: h + ".acme.test", Kind: "host"})
	}
	m.Record("recon_lookup", "subdomains acme.test", "subdomains", "ok", "x", fs)
	names := "www.acme.test admin.acme.test citrix.acme.test help.acme.test"
	if r := lookup(tl, "dns", names); !strings.Contains(r.Out, "probe admin.acme.test") || !strings.Contains(r.Out, "4 names resolve like any made-up name") {
		t.Error("no look at them opened:", r.Out)
	}
	r := call(tl, "recon_probe", map[string]string{"targets": names})
	for _, w := range []string{`help.acme.test: https 200 "Help"`, `made-up name under acme.test (403 "Captcha Challenge"): www.acme.test admin.acme.test citrix.acme.test`, "A bot check answers"} {
		if !strings.Contains(r.Out, w) {
			t.Errorf("no %q in %s", w, r.Out)
		}
	}
	if ls, _ := m.Worth(0, 50); strings.Contains(strings.Join(ls, "\n"), "answers with an error") {
		t.Error("a bot check opened leads:", ls)
	}
	if n.Load() != 5 {
		t.Error("one made-up name is enough:", n.Load())
	}
	if _, ok := m.Get("osm"); ok || strings.Contains(m.Table(), "\nosm-") {
		t.Error("the made-up name became an asset")
	}
}

func TestWhatACommandWasGivenIsNoFind(t *testing.T) {
	needNet(t)
	tl := newTools(t, true)
	tl.Extra = &Extra{ReconDir: t.TempDir()}
	tl.Extra.OpenRecon("acme.test")
	m := tl.Extra.Recon
	m.Record("recon_lookup", "certs acme.test", "certs", "ok", "x", []recon.Fact{{From: "acme.test", Rel: "certificate names", To: "a.acme.test", Kind: "host"}})
	tl.reconSee("run_shell", Result{Ran: true, Input: "cat ~/recon-names.txt; getent hosts guess.acme.test", Out: "a.acme.test\n9.9.9.9 guess.acme.test\nnew.acme.test"})
	if a, _ := m.Get("a.acme.test"); len(a.Sources) != 1 {
		t.Error("osm's own list became a source:", a.Sources)
	}
	if _, ok := m.Get("guess.acme.test"); ok {
		t.Error("a guess became a find")
	}
	if _, ok := m.Get("new.acme.test"); !ok {
		t.Error("a real find was lost")
	}
	m.Record("recon_lookup", "dns a.acme.test", "dns", "ok", "x", []recon.Fact{{To: "a.acme.test", Kind: "host", Note: recon.Wildcard}})
	tl.reconSee("http_request", Result{Ran: true, Input: "GET https://nobody.acme.test/", Out: "HTTP/2 403\r\n\r\nno"})
	if _, ok := m.Get("nobody.acme.test"); ok {
		t.Error("under a wildcard any name answers")
	}
}

func TestOneBadNameStopsNoLookup(t *testing.T) {
	tl := world(t, "acme.test", func(service, path string, q url.Values, body string) (int, string) {
		if service == "cloudflare-dns.com" && strings.Contains(q.Get("name"), "stranger") {
			t.Error("asked about a stranger")
		}
		return 200, `{"Status":3}`
	})
	names := "x.stranger.test"
	for i := range 23 {
		names += fmt.Sprintf(" n%d.acme.test", i)
	}
	r := lookup(tl, "dns", names)
	for _, w := range []string{"n0.acme.test: no address", "x.stranger.test. Look up certs", "ask again about: n20.acme.test n21.acme.test n22.acme.test"} {
		if !strings.Contains(r.Out, w) {
			t.Errorf("no %q in %s", w, r.Out)
		}
	}
	if r := lookup(tl, "dns", "x.stranger.test"); r.Ran {
		t.Error(r.Out)
	}
}

func TestReportIsSavedAndChecked(t *testing.T) {
	tl := world(t, "acme.test", func(service, path string, q url.Values, body string) (int, string) { return 404, "" })
	m := tl.Extra.Recon
	m.Record("recon_lookup", "dns acme.test", "dns", "ok", "acme.test: 9.9.9.1\n  NS ian.ns.example.com", []recon.Fact{{To: "acme-uk.test", Kind: "domain"}, {To: "lost.acme.test", Kind: "host"}})
	tl.ReconReport("NS ns1.example.com and ian.ns.example.com, 9.9.9.1 and 9.9.9.2\n/scope *.acme.test,*.acme-uk.test", "")
	got := tl.ReconLeft()
	for _, w := range []string{"check before you use it: ns1.example.com 9.9.9.2\n", "target's: acme-uk.test\n", "report-", "hosts.csv", "Never looked up (1): lost.acme.test"} {
		if !strings.Contains(got, w) {
			t.Errorf("no %q in %s", w, got)
		}
	}
	b, err := os.ReadFile(filepath.Join(m.Dir(), tl.wrote))
	if err != nil || !strings.Contains(string(b), "Checked by osm") {
		t.Error(err, string(b))
	}
}

// A new conversation gets a fresh jail home; the lists an earlier one collected come back with the map, whichever way it opens.
func TestRestoreReconLists(t *testing.T) {
	dir := t.TempDir()
	m, err := recon.Open(dir, "acme.test")
	if err != nil {
		t.Fatal(err)
	}
	m.Record("recon_probe", "look at shop.acme.test", "probe", "ok", "shop.acme.test: https 200",
		[]recon.Fact{{From: "acme.test", Rel: "subdomain", To: "shop.acme.test", Kind: "host", Note: `https 200 "Shop"`}})
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	for _, task := range []string{"test the login of https://shop.acme.test", "list the subdomains of acme.test"} {
		tl := newFiles(t)
		tl.Extra = &Extra{ReconDir: dir}
		tl.Scope, _ = scope.Parse("*.acme.test")
		tl.Box.Net = true
		if how := tl.Offer(context.Background(), task); !strings.Contains(how, "~/recon-names.txt") {
			t.Errorf("%q: the model isn't told: %s", task, how)
		}
		for file, want := range map[string]string{"recon-names.txt": "shop.acme.test", "recon-urls.txt": "https://shop.acme.test/", "recon-hosts.csv": "shop.acme.test,host,yes,yes"} {
			if b, err := os.ReadFile(filepath.Join(tl.Box.Home, file)); err != nil || !strings.Contains(string(b), want) {
				t.Errorf("%q: %s not restored: %v %q", task, file, err, b)
			}
		}
		if again := tl.Offer(context.Background(), task); strings.Contains(again, "~/recon-names.txt") {
			t.Errorf("%q: told twice: %s", task, again)
		}
	}
}

func TestSubdomainsOneToolOnly(t *testing.T) {
	bin := t.TempDir()
	for name, out := range map[string]string{"subfinder": "a.acme.test", "bbot": "b.acme.test", "amass": "c.acme.test"} {
		os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\necho "+out+"\n"), 0o755)
	}
	t.Setenv("PATH", bin+":/usr/bin:/bin")
	tl := world(t, "acme.test", func(string, string, url.Values, string) (int, string) { return 404, "" })
	out := lookup(tl, "subdomains", "acme.test subfinder").Out
	if !strings.Contains(out, "1 subdomains of acme.test: subfinder 1") || strings.Contains(out, "b.acme.test") || strings.Contains(out, "c.acme.test") {
		t.Error(out)
	}
	if v := tl.Extra.Recon.View(4000); !strings.Contains(v, "subdomains acme.test") {
		t.Error("the quick list closed the lead for the full one: " + v)
	}
	if out := lookup(tl, "subdomains", "acme.test nmap"); out.Ran || !strings.Contains(out.Out, "one of subfinder, bbot, amass") {
		t.Error(out.Out)
	}
}
