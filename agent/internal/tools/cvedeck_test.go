package tools

import (
	"archive/zip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"osm/internal/recon"
)

// tables of CVEDeck's database that osm reads, with made-up bugs; its settings, which may hold keys, are there to be left alone.
const smallDeck = `
CREATE TABLE settings (key TEXT, value TEXT); INSERT INTO settings VALUES ('nvd_key', 'sk-never-shown');
CREATE TABLE feeds_meta (url TEXT, fetched TEXT); INSERT INTO feeds_meta VALUES ('x', '2026-12-25T18:12:17Z');
CREATE TABLE products (vendor TEXT, product TEXT, n INTEGER);
INSERT INTO products VALUES ('apache','http_server',300),('apache','tomcat',200),('x','apache_tomcat',1),('jenkins','gizmo',9),('acme','gizmo',5),('acme','form_seven',3),('other','form_seven',3);
CREATE TABLE vulns (id TEXT, title TEXT, description TEXT, published TEXT, cvss REAL, cvss_vector TEXT, severity TEXT, epss REAL, kev INTEGER, cwes TEXT);
CREATE TABLE cpe_match (vuln_id TEXT, part TEXT, vendor TEXT, product TEXT, version TEXT, v_start TEXT, start_incl INTEGER, v_end TEXT, end_incl INTEGER);
CREATE TABLE packages (vuln_id TEXT, ecosystem TEXT, name TEXT, introduced TEXT, fixed TEXT);
CREATE TABLE exploits (vuln_id TEXT, source TEXT, ref TEXT, rank INTEGER, verified INTEGER);
INSERT INTO vulns VALUES
 ('CVE-2020-0001','Traversal','Path traversal in the server.','2020-01-02T00:00','7.5','CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N','HIGH',0.9,1,'CWE-22'),
 ('CVE-2020-0002','Slow','Takes it down.','2020-01-02T00:00','7.5','CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H','HIGH',0.9,1,'CWE-400'),
 ('CVE-2020-0003','Local','For local users.','2020-01-02T00:00','7.8','CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H','HIGH',0.1,0,''),
 ('CVE-2020-0004','Upload','File upload in a WordPress plugin.','2020-01-02T00:00','9.8','CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H','CRITICAL',0.5,0,''),
 ('CVE-2020-0005','Upload','File upload in a desktop program.','2020-01-02T00:00','9.8','CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H','CRITICAL',0.5,0,''),
 ('CVE-2020-0006','Leftpad','A package.','2020-01-02T00:00','6.1','','MEDIUM',0.1,0,'');
INSERT INTO cpe_match VALUES
 ('CVE-2020-0001','a','apache','http_server','2.4.49','',1,'',0),
 ('CVE-2020-0002','a','apache','http_server','*','2.4.0',1,'2.4.50',0),
 ('CVE-2020-0003','a','apache','http_server','*','',1,'2.4.49',1),
 ('CVE-2020-0003','a','apache','http_server','*','',1,'',0),
 ('CVE-2020-0001','a','apache','tomcat','*','9.0.0',1,'9.0.31',0),
 ('CVE-2020-0004','a','acme','form_seven','*','',1,'5.3.2',0),
 ('CVE-2020-0005','a','other','form_seven','*','',1,'9.0',0);
INSERT INTO packages VALUES ('CVE-2020-0006','npm','leftpad','0','1.3.0');
INSERT INTO exploits VALUES ('CVE-2020-0001','exploitdb','50383',1,1),('CVE-2020-0001','github','x/poc',0,0),('CVE-2020-0004','nuclei','http/x.yaml',1,1);
CREATE VIRTUAL TABLE vulns_fts USING fts5(id, title, description, content='vulns', content_rowid='rowid');
INSERT INTO vulns_fts(vulns_fts) VALUES ('rebuild');`

func deckTools(t *testing.T) *Tools {
	db := filepath.Join(t.TempDir(), "cve deck #1.db")
	if out, err := exec.Command("python3", "-I", "-c", "import sqlite3,sys; sqlite3.connect(sys.argv[1]).executescript(sys.argv[2])", db, smallDeck).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	tl := newTools(t, true)
	tl.Extra = &Extra{Skills: t.TempDir(), CVEDeck: db}
	return tl
}

func TestKnowledgeAsksCVEDeck(t *testing.T) {
	t.Setenv("NUCLEI_TEMPLATES_DIR", t.TempDir())
	tl := deckTools(t)
	for q, want := range map[string][]string{
		"apache 2.4.49":        {"## apache http_server 2.4.49: 3 known CVEs fit", "as of 2026-12-25", "\nCVE-2020-0001 7.5, used in real attacks, exploit: EDB-50383. Traversal\nCVE-2020-0003", "not over the network", "CVE-2020-0002 7.5, used in real attacks, only takes it down"},
		"is apache/2.4.51 bad": {"no CVE that fits this version"},
		"Apache Tomcat 9.0.30": {"## apache tomcat 9.0.30: 1 known"},
		"leftpad 1.2.9":        {"CVE-2020-0006"},
		"leftpad 1.3.0":        {"nothing on that"},
		"apache traversal":     {"1 known CVEs with these words", "CVE-2020-0001"},
		`apache " OR 1 --`:     {"nothing on that"},
		"cve-2020-0001":        {"## CVE-2020-0001 Traversal", "affected: apache http_server: 2.4.49; apache tomcat: from 9.0.0 before 9.0.31", "exploited in the wild", "EPSS 90.0%", "EDB-50383"},
		"EDB-50383":            {"/install-tools exploitdb"},
	} {
		out := call(tl, "knowledge", map[string]string{"query": q}).Out
		for _, w := range want {
			if !strings.Contains(out, w) {
				t.Errorf("%q lacks %q: %s", q, w, out)
			}
		}
	}
	tl.Extra.CVEDeck = filepath.Join(t.TempDir(), "gone.db")
	if out := call(tl, "knowledge", map[string]string{"query": "apache 2.4.49"}).Out; !strings.Contains(out, "nothing on that") || !strings.Contains(out, "CVEDeck's database can't be read") {
		t.Error(out)
	}
	if strings.Contains(deckPy, "settings") {
		t.Error("its settings can hold keys")
	}
}

func TestVersionsAreLookedUpUnasked(t *testing.T) {
	tl := deckTools(t)
	m, err := recon.Open(t.TempDir(), "acme.test")
	if err != nil {
		t.Fatal(err)
	}
	tl.Extra.Recon = m
	answer := Result{Ran: true, Input: "GET https://acme.test/", Out: "HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (Unix)\r\n\r\n" + `<link href="/wp-content/plugins/form-seven/a.css?ver=5.3.1">`}
	out := tl.Bugs("http_request", answer)
	for _, w := range []string{"Apache 2.4.49: CVE-2020-0001", "form-seven 5.3.1: CVE-2020-0004", "never a finding"} {
		if !strings.Contains(out, w) {
			t.Errorf("lacks %q: %s", w, out)
		}
	}
	for _, w := range []string{"CVE-2020-0002", "CVE-2020-0003", "CVE-2020-0005"} { // takes it down, local, another product's
		if strings.Contains(out, w) {
			t.Errorf("has %q: %s", w, out)
		}
	}
	if again := tl.Bugs("http_request", answer); again != "" {
		t.Error("said twice: " + again)
	}
	if v := m.View(4000); !strings.Contains(v, "cve acme.test: Apache 2.4.49: CVE-2020-0001") {
		t.Error("no lead: " + v)
	}
	if out := tl.Helper().Bugs("read", answer); out != "" {
		t.Error("a file is no answer: " + out)
	}
	tl.Extra.CVEDeck = ""
	if out := tl.Helper().Bugs("http_request", Result{Ran: true, Out: "Server: Apache/2.4.48"}); out != "" {
		t.Error(out)
	}
}

func TestOneExploitOutOfTheArchive(t *testing.T) {
	tl := deckTools(t)
	tl.Extra.ExploitDB = filepath.Join(t.TempDir(), "exploitdb.zip")
	f, _ := os.Create(tl.Extra.ExploitDB)
	z := zip.NewWriter(f)
	for n, text := range map[string]string{"exploitdb-main/exploits/multiple/webapps/50383.sh": "curl $1/cgi-bin/", "exploitdb-main/shellcodes/x/50384.c": "no",
		"exploitdb-main/files_exploits.csv": "id,file,description\n1,a,Gizmo 1.4 - 'User-Agentt' Code Execution\n2,b,\"Gizmo 1.49, Upload\"\n3,c,Gizmo 1.4 - XSS\n"} {
		w, _ := z.Create(n)
		w.Write([]byte(text))
	}
	z.Close()
	f.Close()
	out := call(tl, "knowledge", map[string]string{"query": "exploit-db 50383"}).Out
	if b, _ := os.ReadFile(filepath.Join(tl.Box.Home, "exploit-50383.sh")); !strings.Contains(out, "~/exploit-50383.sh") || !strings.Contains(out, "a stranger's code") || string(b) != "curl $1/cgi-bin/" {
		t.Errorf("%s\n%s", b, out)
	}
	if out := call(tl, "knowledge", map[string]string{"query": "gizmo 1.4"}).Out; !strings.Contains(out, "EDB-3 Gizmo 1.4 - XSS\nEDB-1 Gizmo 1.4 - 'User-Agentt'") || strings.Contains(out, "EDB-2") {
		t.Error(out)
	}
	if out := call(tl, "knowledge", map[string]string{"query": "EDB-50384"}).Out; !strings.Contains(out, "no such number") {
		t.Error(out)
	}
}
