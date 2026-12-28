package recon

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestSoftware(t *testing.T) {
	for in, want := range map[string]string{
		"HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (Unix) OpenSSL/1.1.1k PHP/7.4.3\r\nX-Powered-By: PHP/7.4.3\r\n\r\n":          "Apache 2.4.49, OpenSSL 1.1.1k, PHP 7.4.3",
		"HTTP/1.1 200 OK\nServer: nginx\nX-Powered-By: ASP.NET\nX-AspNet-Version: 4.0.30319\n\n":                               "",
		"HTTP/1.1 404 Not Found\n\n<h3>Apache Tomcat/9.0.30</h3>":                                                              "Apache Tomcat 9.0.30",
		"<address>Apache/2.4.29 (Ubuntu) Server at x.test Port 80</address>":                                                   "Apache 2.4.29",
		"Server: Jetty(9.4.11.v20180605)\nX-Jenkins: 2.401.1\n":                                                                "Jetty 9.4.11.v20180605, Jenkins 2.401.1",
		"22/tcp open  ssh     OpenSSH 7.2p2 Ubuntu 4ubuntu2.8 (Ubuntu Linux; protocol 2.0)\n80/tcp open  http    nginx 1.18.0": "OpenSSH 7.2p2, nginx 1.18.0",
		`<meta name="generator" content="WordPress 6.1.1" /><link href="/wp-content/plugins/contact-form-7/a.css?ver=5.3.1"><script src="/wp-content/plugins/contact-form-7/b.js?ver=5.3.1">` +
			`<link href="/wp-content/themes/shop/s.css?ver=6.1.1"><script src="/wp-content/plugins/slider/x.js?ver=1.2"></script><script src="/wp-content/plugins/slider/jq.js?ver=3.4.1">`: "WordPress 6.1.1, contact-form-7 5.3.1 plugin",
		"version 2.0 of the text, see https://x.test/lib/3.4.1/a.js": "",
	} {
		var got []string
		for _, p := range Software(in) {
			got = append(got, strings.TrimSpace(fmt.Sprintf("%s %s %s", p.Name, p.Version, map[bool]string{true: "plugin"}[p.Plugin])))
		}
		if s := strings.Join(got, ", "); s != want {
			t.Errorf("%.60q: %q, want %q", in, s, want)
		}
	}
	for note, want := range map[string]string{`https 200 "Shop" (nginx/1.18.0)`: "nginx 1.18.0", OpenPorts + "22 ssh OpenSSH 7.2p2 Ubuntu 4ubuntu2.8, 80 http nginx": "OpenSSH 7.2p2", RunsOn + "PHP/8.1.2, nginx": "PHP 8.1.2"} {
		var got []string
		for _, p := range (Fact{Note: note}).Software() {
			got = append(got, p.Name+" "+p.Version)
		}
		if s := strings.Join(got, ", "); s != want {
			t.Errorf("%q: %q, want %q", note, s, want)
		}
	}
}

func TestAVersionWithKnownBugsIsOneLead(t *testing.T) {
	m, err := Open(t.TempDir(), "acme.test")
	if err != nil {
		t.Fatal(err)
	}
	m.Fits("a.acme.test", "nginx 1.18.0", "CVE-2021-1 7.7", false)
	m.Fits("b.acme.test", "nginx 1.18.0", "CVE-2021-1 7.7", false)
	m.Fits("a.acme.test", "PHP 8.1.2", "CVE-2024-2 9.8, used in real attacks", true)
	ls := slices.DeleteFunc(m.open(), func(l *Lead) bool { return l.Do != "cve" })
	if len(ls) != 2 || !strings.Contains(ls[0].String(), "[86] cve a.acme.test: PHP 8.1.2: CVE-2024-2") {
		t.Fatalf("%v", ls)
	}
}
