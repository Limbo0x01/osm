package recon

import (
	"strings"
	"testing"
)

func TestRunsIn(t *testing.T) {
	for _, c := range []struct{ answer, want string }{
		{"HTTP/2 200 \r\nserver: cloudflare\r\ncf-ray: 8-AMS\r\n\r\n<script src=/_next/static/a.js>", "behind Cloudflare; runs Next.js"},
		{"HTTP/1.1 200 OK\nServer: nginx/1.18\nX-Powered-By: PHP/8.1\nSet-Cookie: PHPSESSID=1\n\n/wp-content/x", "runs nginx/1.18, PHP/8.1, WordPress"},
		{"HTTP/1.1 403 Forbidden\nServer: AkamaiGHost\nSet-Cookie: _abck=1\n\n", "behind Akamai"},
		{"HTTP/1.1 301 Moved\nServer: Apache\n\nHTTP/2 200\nserver: cloudflare\ncf-ray: 1\n\n/wp-content/", "runs Apache"}, // what comes after a redirect may be elsewhere
		{"HTTP/1.1 200 OK\nServer: Apache\n\ncf-ray: a page about headers\nserver: cloudflare", "runs Apache"},
		{"server: cloudflare", ""},
	} {
		if s := strings.Join(RunsIn(c.answer).Notes(), "; "); s != c.want {
			t.Errorf("%q: %q, not %q", c.answer, s, c.want)
		}
	}
}

func TestSystem(t *testing.T) {
	for in, want := range map[string]string{
		"Apache/2.4.41 (Ubuntu)": "Linux (Ubuntu)", "22 ssh OpenSSH 8.4p1 Debian 5+deb11u1": "Linux (Debian)", "Apache/2.4.6 (Red Hat Enterprise Linux)": "Linux (Red Hat)",
		"Microsoft-IIS/10.0": "Windows", "Apache/2.4.58 (Win64) PHP/8.2": "Windows", "135 msrpc Microsoft Windows RPC": "Windows", "ASP.NET": "Windows", "3389 ms-wbt-server": "Windows",
		"3389 ms-wbt-server xrdp": "Linux", "445 microsoft-ds": "", "nginx/1.18": "", "Darwin": "", "winstone": "", "OpenSSH 9.6": ""} {
		if s := osIn(in); s != want {
			t.Errorf("%s: %q, not %q", in, s, want)
		}
	}
	m, err := Open(t.TempDir(), "acme.test")
	if err != nil {
		t.Fatal(err)
	}
	m.Record("recon_probe", "x", "probe", "ok", "", []Fact{{To: "acme.test", Kind: "domain", Note: "https 200 \"x\" (Apache/2.4.41 (Ubuntu))"}, {From: "acme.test", Rel: "subdomain", To: "w.acme.test", Kind: "host", Note: OpenPorts + "80 http, 3389 ms-wbt-server"},
		{From: "acme.test", Rel: "subdomain", To: "n.acme.test", Kind: "host"}, {From: "acme.test", Rel: "subdomain", To: "u.acme.test", Kind: "host"}})
	m.Record("run_shell", "nmap -sV n.acme.test", "run_shell", "ok", "22/tcp open ssh\nService Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel", nil)
	m.Record("run_shell", "nmap -sV n.acme.test u.acme.test", "run_shell", "ok", "Service Info: OS: Windows", nil) // whose?
	all := m.Runs()
	if s := strings.Join(all["acme.test"].Tech, ", "); s != "Apache/2.4.41 (Ubuntu)" {
		t.Errorf("the server is %q", s)
	}
	for n, want := range map[string]string{"acme.test": "Linux (Ubuntu)", "w.acme.test": "Windows", "n.acme.test": "Linux", "u.acme.test": ""} {
		if s := strings.Join(all[n].OS, ", "); s != want {
			t.Errorf("%s: %q, not %q", n, s, want)
		}
	}
}

func TestRunsAndDead(t *testing.T) {
	m, err := Open(t.TempDir(), "acme.test")
	if err != nil {
		t.Fatal(err)
	}
	host := func(n string, notes ...string) (fs []Fact) {
		for _, s := range append(notes, "") {
			fs = append(fs, Fact{From: "acme.test", Rel: "subdomain", To: n + ".acme.test", Kind: "host", Note: s})
		}
		return fs
	}
	m.Record("recon_probe", "x", "probe", "ok", "", append(host("old", "https 200 (cloudflare)", OpenPorts+"443 ssl/http nginx, 22 ssh OpenSSH 9.6"), host("shop", "https 200 (nginx/1.18)", Behind+"Fastly", RunsOn+"PHP/8.1")...))
	m.Record("recon_ports", "x", "ports", "ok", "", append(host("ssh", OpenPorts+"22 ssh"), append(host("api"), host("back")...)...))
	m.Record("run_shell", "curl -si https://api.acme.test/", "run_shell", "ok", "HTTP/2 200 \nx-amz-cf-id: 1\n\n", nil)
	m.Record("run_shell", "curl -si https://api.acme.test/ https://shop.acme.test/", "run_shell", "ok", "HTTP/2 200 \nx-iinfo: 1\n\n", nil)
	m.Record("run_shell", "wafw00f https://ssh.acme.test", "run_shell", "ok", "[+] The site \x1b[1;94mhttps://ssh.acme.test\x1b[0m is behind \x1b[1;96mWordfence (Defiant)\x1b[0m WAF.", nil)
	m.Record("recon_probe", "look at ssh.acme.test", "probe", "ok", "No web server on 443 and 80: ssh.acme.test", nil)
	m.Record("http_request", "curl https://back.acme.test/", "http_request", "ok", "curl: (7) Failed to connect", nil)
	all := m.Runs()
	for n, want := range map[string]string{"old": "behind Cloudflare; runs nginx, OpenSSH 9.6", "shop": "behind Fastly; runs nginx/1.18, PHP/8.1", "api": "behind CloudFront", "ssh": "behind Wordfence", "back": ""} {
		if s := strings.Join(all[n+".acme.test"].Notes(), "; "); s != want {
			t.Errorf("%s: %q, not %q", n, s, want)
		}
	}
	marks := func(n string) Mark { return m.Marks(m.Opened, nil)[n+".acme.test"] }
	if marks("back")&Dead == 0 || marks("ssh")&Dead != 0 || marks("api")&(Dead|Live) != Live {
		t.Error("dead is what nothing answers on", marks("back"), marks("ssh"), marks("api"))
	}
	m.Record("http_request", "curl https://back.acme.test/", "http_request", "ok", "HTTP/2 200 \n", nil)
	if marks("back")&(Dead|Live) != Live {
		t.Error("it is back")
	}
}

func TestEndpoints(t *testing.T) {
	m, err := Open(t.TempDir(), "acme.test")
	if err != nil {
		t.Fatal(err)
	}
	m.Record("recon_lookup", "x", "x", "ok", "", []Fact{{From: "acme.test", Rel: "subdomain", To: "api.acme.test", Kind: "host"}})
	m.Record(Scripts, "https://acme.test/static/app.js?v=1", "http_request", "ok", "/api/colors\n/api/admin/users?id=1\napi/v1/fonts\nhttps://api.acme.test/v2/pay\nhttps://cdn.vendor.test/api/x\n/api/colors\n/api/user/${e.id}/x\n…", nil)
	var got []string
	for _, e := range m.Endpoints(3) {
		got = append(got, e.URL)
	}
	if s := strings.Join(got, " "); s != "https://acme.test/api/admin/users https://acme.test/api/user/:id/x https://acme.test/api/colors https://api.acme.test/v2/pay" {
		t.Error(s)
	}
	if m.Marks(m.Opened, nil)["acme.test"]&Looked != 0 {
		t.Error("a script's step is no call of its own")
	}
}
