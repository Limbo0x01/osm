package recon

import (
	"encoding/base64"
	"os"
	"strings"
	"testing"
	"time"
)

// burpFile: items as Burp Suite saves them ("Save selected items"), with its document type in front.
func burpFile(items ...string) string {
	return `<?xml version="1.0"?>
<!DOCTYPE items [
<!ELEMENT items (item*)>
<!ATTLIST items burpVersion CDATA "">
<!ATTLIST items exportTime CDATA "">
<!ELEMENT item (time, url, host, port, protocol, method, path, extension, request, status, responselength, mimetype, response, comment)>
<!ELEMENT time (#PCDATA)>
<!ELEMENT url (#PCDATA)>
<!ELEMENT host (#PCDATA)>
<!ATTLIST host ip CDATA "">
<!ELEMENT request (#PCDATA)>
<!ATTLIST request base64 (true|false) "false">
<!ELEMENT response (#PCDATA)>
<!ATTLIST response base64 (true|false) "false">
]>
<items burpVersion="2026.1" exportTime="Thu Dec 31 10:00:00 EET 2026">
` + strings.Join(items, "\n") + "\n</items>\n"
}

func burpItem(method, addr, status, mime, request string) string {
	u := strings.SplitN(strings.SplitN(addr, "://", 2)[1], "/", 2)
	return `  <item>
    <time>Thu Dec 31 09:59:00 EET 2026</time>
    <url><![CDATA[` + addr + `]]></url>
    <host ip="192.0.2.7">` + u[0] + `</host>
    <port>443</port>
    <protocol>https</protocol>
    <method><![CDATA[` + method + `]]></method>
    <path><![CDATA[/` + u[1] + `]]></path>
    <extension>null</extension>
    <request base64="true"><![CDATA[` + base64.StdEncoding.EncodeToString([]byte(request)) + `]]></request>
    <status>` + status + `</status>
    <responselength>120</responselength>
    <mimetype>` + mime + `</mimetype>
    <response base64="false"><![CDATA[HTTP/2 200 OK
Set-Cookie: sid=SECRETPLAIN

{"password":"SECRETBODY"}]]></response>
    <comment>SECRETCOMMENT</comment>
  </item>`
}

func TestBurpsItemsComeInWithoutTheSession(t *testing.T) {
	dir := t.TempDir()
	m, err := Open(dir, "acme.test")
	if err != nil {
		t.Fatal(err)
	}
	m.Record("recon_lookup", "subdomains acme.test", "subfinder", "ok", "x", []Fact{{To: "known.acme.test", Kind: "host"}})
	in := func(h string) bool { return h == "app.acme.test" }
	file := burpFile(
		burpItem("GET", "https://app.acme.test/api/orders?id=7&token=SECRETQUERY", "200", "JSON", "GET /api/orders HTTP/2\r\nCookie: sid=SECRETCOOKIE\r\n\r\n"),
		burpItem("GET", "https://app.acme.test/api/orders?id=8&token=other", "200", "JSON", "x"), // the same address
		burpItem("POST", "https://app.acme.test/login", "302", "", "user=bob&password=SECRETFORM"),
		burpItem("GET", "https://known.acme.test/", "", "", "x"), // no answer; not in the scope, but in the map
		burpItem("GET", "https://www.google-analytics.com/collect?v=1", "200", "script", "x"),
		burpItem("GET", "https://evil\u202e.acme.test/", "200", "HTML", "x"),
		burpItem("G\u202eET", "https://app.acme.test/odd", "2\u202e00", "HT\u202eML", "x"),
		burpItem("GET", "ftp://app.acme.test/file", "200", "HTML", "x"),
	)
	said, err := m.ImportBurp(strings.NewReader(file), in)
	if err != nil || said != "imported from Burp: 4 addresses on 2 hosts; left out 1 hosts that are not in your scope (www.google-analytics.com)" {
		t.Fatal(said, err)
	}
	b, _ := os.ReadFile(m.File())
	all := string(b)
	for _, no := range []string{"SECRET", "\u202e", "google", "ftp:", "Cookie"} {
		if strings.Contains(all, no) {
			t.Errorf("%q came into the map", no)
		}
	}
	for _, yes := range []string{`GET https://app.acme.test/api/orders?id=\u0026token= 200 JSON`, "POST https://app.acme.test/login 302", "GET https://known.acme.test/", `\nhttps://app.acme.test/odd"`} {
		if !strings.Contains(all, yes) {
			t.Errorf("%q is missing in\n%s", yes, all)
		}
	}
	marks := m.Marks(time.Time{}, in)
	if k := marks["app.acme.test"]; k&Live == 0 || k&(Looked|Tested) != 0 {
		t.Errorf("app.acme.test %b: live, and osm has not looked at it yet", k)
	}
	if k := marks["known.acme.test"]; k&(Live|Looked|Tested) != 0 {
		t.Errorf("known.acme.test %b: nothing answered there", k)
	}
	m.SetScope(in)
	if got := m.Ask("untested", ""); !strings.Contains(got, "app.acme.test") || strings.Contains(got, "known.acme.test") {
		t.Errorf("osm should go on with the host Burp saw: %s", got)
	}
	steps := len(m.Steps)
	if _, err := m.ImportBurp(strings.NewReader(file), in); err != nil || len(m.Steps) != steps {
		t.Errorf("the same file twice: %d steps, then %d (%v)", steps, len(m.Steps), err)
	}
	if said, err = m.ImportBurp(strings.NewReader(file), nil); err != nil || !strings.Contains(said, "left out 1 hosts") {
		t.Errorf("without a scope only what the map knows comes in: %s %v", said, err)
	}
	for _, bad := range []string{"<items></items>", "<html><body>hello", burpFile(burpItem("GET", "https://app.acme.test/", "200", "", "x"))[:900], `<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><items><item><url>https://app.acme.test/&e;</url></item></items>`} {
		if said, err := m.ImportBurp(strings.NewReader(bad), in); err == nil {
			t.Errorf("took in %.40q: %s", bad, said)
		}
	}
}
