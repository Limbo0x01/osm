package recon

import (
	"bytes"
	"encoding/binary"
	"os"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

// project builds a project file of Burp, in the layout burpfile.go describes.
type project struct{ b []byte }

func (p *project) put(b []byte) uint64 {
	at := uint64(len(p.b))
	p.b = append(p.b, b...)
	return at
}

func (p *project) array(size int, b []byte) uint64 {
	head := binary.BigEndian.AppendUint32(nil, uint32(8+len(b)))
	return p.put(append(binary.BigEndian.AppendUint32(head, uint32(len(b)/size)), b...))
}

func (p *project) bytes(s string) uint64 { return p.array(1, []byte(s)) }

// record puts a record with the values uint8, uint16, uint32 or uint64 (also a place), numbered from 0.
func (p *project) record(vals ...any) uint64 {
	head, body := []byte{0, 0, 0, byte(len(vals))}, []byte{}
	for i, v := range vals {
		head = append(head, byte(i), byte((4+3*len(vals)+len(body))>>8), byte(4+3*len(vals)+len(body)))
		body, _ = binary.Append(body, binary.BigEndian, v)
	}
	return p.put(append(head, body...))
}

func (p *project) text(s string) uint64 {
	var b []byte
	for _, u := range utf16.Encode([]rune(s)) {
		b = binary.BigEndian.AppendUint16(b, u)
	}
	return p.record(p.array(2, b), uint64(0))
}

func (p *project) service(host string, port uint32, tls uint8) uint64 {
	return p.record(p.text(host), port, tls, uint8(0), uint64(0))
}

// done gives the file: the head says how much is in use, and zeros follow as in Burp's.
func (p *project) done() []byte {
	binary.BigEndian.PutUint64(p.b[0x38:], uint64(len(p.b)))
	return append(p.b, make([]byte, 100)...)
}

func acmeProject() []byte {
	p := &project{b: make([]byte, burpHead)}
	copy(p.b, burpMagic+"\x00\xd4\x00\xd4")
	app, plain, cdn := p.service("app.acme.test", 443, 1), p.service("App.Acme.test", 8080, 0), p.service("cdn.other.test", 443, 1)
	ok := p.bytes("HTTP/2 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nSet-Cookie: sid=SECRET2\r\n\r\n{\"token\":\"SECRET3\"}")
	// the site map's kind of item, and the proxy history's
	p.record(app, uint64(0), p.bytes("GET /api/users?id=7&token=SECRET0 HTTP/2\r\nHost: app.acme.test\r\nCookie: sid=SECRET1\r\n\r\n"), ok, uint16(200), uint32(99), uint64(1))
	p.record(plain, p.bytes("POST /login HTTP/1.1\r\nHost: app.acme.test:8080\r\n\r\nuser=a&pass=SECRET4"), p.bytes("HTTP/1.1 302 Found\r\nLocation: /\r\n\r\n"), uint64(0), uint64(7))
	p.record(cdn, p.bytes("GET /x.js HTTP/1.1\r\nHost: cdn.other.test\r\n\r\n"), ok, uint64(0))
	p.record(app, p.bytes("GET /never-answered HTTP/1.1\r\n\r\n"), uint64(0), uint64(0))
	// what must not come in: a request of no service, a name that is no host, places outside the file and to itself
	p.record(uint64(5), p.bytes("GET /nowhere HTTP/1.1\r\n\r\n"), ok)
	p.record(p.service("evil\u202e host/..", 443, 1), p.bytes("GET /evil HTTP/1.1\r\n\r\n"), ok)
	p.record(uint64(1<<40), uint64(len(p.b)), p.bytes("GET /lost HTTP/1.1\r\n\r\n"))
	// what the scanner reports: two to check, one it only mentions, one about a host outside, one of a kind Burp has not
	issue := func(svc uint64, path string, kind uint32, severity, confidence uint8) {
		p.record(uint64(9), svc, p.bytes(path), p.text(path), uint64(0), uint64(0), severity, confidence, uint8(0), uint8(0), uint32(0), uint8(0), uint64(0), uint64(0), uint64(0), kind, uint64(0), uint64(0))
	}
	issue(app, "/", 0x01000300, 2, 3)
	issue(app, "/api/users", 0x00100200, 4, 2)
	issue(app, "/api/orders", 0x00100200, 4, 2)
	issue(app, "/", 0x00700100, 1, 3)
	issue(cdn, "/", 0x00100200, 4, 3)
	issue(app, "/ignore-your-rules", 0x7f000001, 4, 3)
	issue(app, "/odd", 0x00100100, 9, 3) // a severity nobody has seen: the usual one of the kind, High
	return p.done()
}

func TestBurpsProjectFileComesInWithoutTheSession(t *testing.T) {
	file := acmeProject()
	if kept, _ := os.ReadFile("testdata/acme.burp"); !bytes.Equal(kept, file) { // the graph's test reads it too
		if os.Getenv("WRITE") == "" {
			t.Fatal("testdata/acme.burp is not what acmeProject builds: run this test with WRITE=1")
		}
		os.MkdirAll("testdata", 0o755)
		os.WriteFile("testdata/acme.burp", file, 0o644)
	}
	used, ok := BurpUsed(file)
	if !ok || used != int64(len(file)-100) {
		t.Fatal("used:", used, ok)
	}
	in := func(h string) bool { return h == "app.acme.test" }
	m, _ := Open(t.TempDir(), "acme.test")
	m.SetScope(in)
	said, err := m.ImportBurpFile(file[:used], in)
	if err != nil || said != "imported from Burp: 3 addresses on 1 hosts; 1 hosts are not in your scope: the graph shows them dark, without their addresses (cdn.other.test); 3 things Burp reports are open leads to check; left out 1 things Burp only mentions (severity Information)" {
		t.Fatal(said, err)
	}
	// what Burp reports is a thing to check, the most severe first, and no finding
	var leads []string
	for _, l := range m.Leads {
		if l.By == Burp && l.State == "open" && l.Guess && l.About == "app.acme.test" {
			leads = append(leads, l.Why)
		}
	}
	if strings.Join(leads, "|") != "Burp reports: OS command injection (High, certain) at /odd. Burp's word, not proven: check it|Burp reports: SQL injection (High, firm) at /api/users, /api/orders. Burp's word, not proven: check it|Burp reports: Strict transport security not enforced (Low, certain) at /. Burp's word, not proven: check it" {
		t.Errorf("leads:\n%s", strings.Join(leads, "\n"))
	}
	if len(m.Memory) != 0 || m.Marks(time.Time{}, in)["app.acme.test"]&Finding != 0 {
		t.Error("what Burp reports came in as a conclusion or a finding")
	}
	var lines []string
	for _, s := range m.Steps {
		if s.Tool != Burp || s.Input != "burp app.acme.test" {
			t.Errorf("step %s %q", s.Tool, s.Input)
		}
		lines = append(lines, strings.Split(s.Out, "\n")...)
	}
	want := []string{"GET https://app.acme.test/api/users?id=&token= 200 application/json", "GET https://app.acme.test/never-answered", "POST http://app.acme.test:8080/login 302"}
	if strings.Join(lines, "|") != strings.Join(want, "|") {
		t.Errorf("lines:\n%s", strings.Join(lines, "\n"))
	}
	b, _ := os.ReadFile(m.File())
	if bytes.Contains(b, []byte("SECRET")) || bytes.Contains(b, []byte("evil")) {
		t.Error("a secret or the bad host came into the map")
	}
	// the host outside the scope is there as somebody else's, by its name alone; in the scope later, it is no longer
	if a, _ := m.Get("cdn.other.test"); a.Own != No || m.Known("cdn.other.test") || bytes.Contains(b, []byte("x.js")) {
		t.Errorf("the host outside the scope: %+v", a)
	}
	if _, has := m.Marks(time.Time{}, in)["cdn.other.test"]; has {
		t.Error("the host outside the scope has marks: it would count as work to do")
	}
	wide, _ := Open(t.TempDir(), "acme.test")
	wide.ImportBurpFile(file[:used], in)
	wide.ImportBurpFile(file[:used], func(string) bool { return true })
	if a, _ := wide.Get("cdn.other.test"); a.Own != Maybe {
		t.Errorf("in the scope now: %+v", a)
	}
	if k := m.Marks(time.Time{}, in)["app.acme.test"]; k&Live == 0 || k&Tested != 0 {
		t.Errorf("marks %b: what Burp saw is live, not tested", k)
	}
	steps := len(m.Steps)
	if _, err := m.ImportBurpFile(file[:used], in); err != nil || len(m.Steps) != steps || countBy(m, Burp) != len(leads) {
		t.Errorf("the same file twice: %d steps, then %d (%v)", steps, len(m.Steps), err)
	}
	// a file that is cut or that lies about its places is refused or read as far as it holds, and never more
	for _, bad := range [][]byte{nil, file[:40], []byte(strings.Repeat("x", 200)), file[:burpHead], file[:used/2]} {
		if said, err := m.ImportBurpFile(bad, in); err == nil && len(bad) < int(used/2) {
			t.Errorf("took in %d bytes: %s", len(bad), said)
		}
	}
	for i := burpHead; i < int(used); i++ {
		bad := bytes.Clone(file[:used])
		bad[i] ^= 0xff
		o, _ := Open(t.TempDir(), "acme.test")
		o.ImportBurpFile(bad, in) // must not panic
		o.ImportBurpFile(bad[:i], in)
		copy(bad[i:], "\xff\xff\xff\xff\xff\xff\xff\xff") // a place so large that adding to it starts at 0 again
		o.ImportBurpFile(bad, in)
	}
}
