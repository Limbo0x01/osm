package graph

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"osm/internal/recon"
)

func ask(x, y, scale float64, flags uint32) []byte {
	var b []byte
	for _, v := range []float64{x, y, scale, 1e6, 0, 0} {
		b = binary.LittleEndian.AppendUint64(b, math.Float64bits(v))
	}
	b = append(b, make([]byte, 16)...)
	for _, v := range []uint32{800, 600, flags, 0} {
		b = binary.LittleEndian.AppendUint32(b, v)
	}
	return append(b, make([]byte, 8)...)
}

func TestFeedGivesOnlyWhatIsNew(t *testing.T) {
	m, err := recon.Open(t.TempDir(), "acme.test")
	if err != nil {
		t.Fatal(err)
	}
	m.Record("recon_lookup", "subdomains acme.test", "subfinder", "ok", "x", []recon.Fact{
		{From: "acme.test", Rel: "subdomain", To: "a.acme.test", Kind: "host", Note: recon.OpenPorts + "22 ssh OpenSSH 9.6, 8443 http nginx"},
		{From: "acme.test", Rel: "certificate names", To: "other.test", Kind: "domain"}, {From: "acme.test", Rel: "name matches", To: "AS64500", Kind: "asn"}})
	d := &feed{given: map[string]string{}}
	fs := d.frames(m)
	if len(fs) != 1 {
		t.Fatalf("%d frames", len(fs))
	}
	f := fs[0]
	all := strings.Join(f.strs, "\n")
	for _, w := range []string{"a.acme.test:8443", "http nginx", "CERTIFICATE_NAMES", "other.test", "acme.test step 1"} {
		if !strings.Contains(all, w) {
			t.Errorf("%q is missing in\n%s", w, all)
		}
	}
	for _, r := range f.recs { // whose it is, nobody has shown
		if r.op == opNode && f.strs[r.a] == "other.test" && r.state != hypothesis {
			t.Error("other.test must be a hypothesis")
		}
		if r.op == opNode && f.strs[r.a] == "a.acme.test" && r.state != observed {
			t.Error("a host under a confirmed domain is theirs")
		}
		if r.op == opEdge && f.strs[r.rel] == "NAME_MATCHES" && r.state != inferred {
			t.Error("a name that matches is only inferred")
		}
	}
	if fs := d.frames(m); len(fs) != 0 {
		t.Errorf("nothing is new, and still %d records", len(fs[0].recs))
	}
	m.Record("recon_lookup", "dns a.acme.test", "dns", "ok", "x", []recon.Fact{{From: "a.acme.test", Rel: "address", To: "192.0.2.1", Kind: "ip"}})
	if fs := d.frames(m); len(fs) != 1 || len(fs[0].recs) > 6 {
		t.Errorf("one address: %+v", fs)
	}
}

// What Shodan saw is on the graph as inferred, unless a scan has seen the port itself.
func TestFeedGivesShodansPorts(t *testing.T) {
	m, err := recon.Open(t.TempDir(), "acme.test")
	if err != nil {
		t.Fatal(err)
	}
	m.Record("recon_lookup", "ports a.acme.test", "ports", "ok", "x", []recon.Fact{{From: "acme.test", Rel: "subdomain", To: "a.acme.test", Kind: "host", Note: recon.ShodanPorts + "80, 443"}})
	m.Record("recon_ports", "a.acme.test", "recon_ports", "ok", "x", []recon.Fact{{To: "a.acme.test", Kind: "host", Note: recon.OpenPorts + "443"}})
	d, got := &feed{given: map[string]string{}}, map[string]byte{}
	for _, f := range d.frames(m) {
		for _, r := range f.recs {
			if r.op == opEdge && f.strs[r.rel] == "HOSTS" {
				if _, twice := got[f.strs[r.b]]; twice || f.strs[r.a] != "a.acme.test" {
					t.Errorf("%s twice, or on %s", f.strs[r.b], f.strs[r.a])
				}
				got[f.strs[r.b]] = r.state
			}
		}
	}
	if len(got) != 2 || got["a.acme.test:80"] != inferred || got["a.acme.test:443"] != observed {
		t.Errorf("ports %v", got)
	}
	if fs := d.frames(m); len(fs) != 0 {
		t.Error("nothing is new")
	}
}

// fromFile is a map as watch gets it.
func fromFile(t *testing.T, m *recon.Map) *recon.Map {
	t.Helper()
	var out recon.Map
	b, err := json.Marshal(m)
	if err == nil {
		err = json.Unmarshal(b, &out)
	}
	if err != nil {
		t.Fatal(err)
	}
	return &out
}

// What a script names hangs see-through on its host, unless somebody has asked for it; then it is there as any page.
func TestFeedGivesEndpointsOfScripts(t *testing.T) {
	m, err := recon.Open(t.TempDir(), "acme.test")
	if err != nil {
		t.Fatal(err)
	}
	m.Record("http_request", "curl https://acme.test/api/seen", "http_request", "ok", "HTTP/2 200 \nserver: cloudflare\n", nil)
	m.Record(recon.Scripts, "https://acme.test/app.js?t=hush", "http_request", "ok", "/api/seen\n/api/admin", nil)
	m = fromFile(t, m)
	d := &feed{given: map[string]string{}, marked: map[string]string{}}
	state := map[string]byte{}
	for _, f := range d.frames(m) {
		for _, r := range f.recs {
			if r.op == opEdge && f.strs[r.a] == "acme.test" {
				state[f.strs[r.b]] = r.state
			}
		}
		if strings.Contains(strings.Join(f.strs, " "), "hush") {
			t.Error("a query may hold a secret")
		}
	}
	if len(state) != 2 || state["https://acme.test/api/seen"] != observed || state["https://acme.test/api/admin"] != inferred {
		t.Error(state)
	}
	if b := string(bytes.Join(d.marks(m, m.Opened.Add(-time.Hour), nil), nil)); !strings.Contains(b, "domain\tacme.test\t73\tCloudflare\t\t\n") || !strings.Contains(b, "https://acme.test/api/admin\t64\t\t\t\n") {
		t.Errorf("%q", b)
	}
	m.Record("http_request", "curl https://acme.test/api/admin", "http_request", "ok", "HTTP/2 403 \n", nil)
	for _, f := range d.frames(m) {
		for _, r := range f.recs {
			if r.op == opEdge && r.state != observed {
				t.Error("it answered now")
			}
		}
	}
}

// What Burp reports hangs on its hosts as one see-through node of a kind; it is no finding, and dark once nobody holds it.
func TestFeedShowsWhatBurpReports(t *testing.T) {
	m, err := recon.Open(t.TempDir(), "acme.test")
	if err != nil {
		t.Fatal(err)
	}
	in := func(h string) bool { return strings.HasSuffix(h, "acme.test") }
	report := `<issues><issue><type>1049088</type><host>https://app.acme.test</host><path>/a</path><severity>High</severity><confidence>Firm</confidence></issue>` +
		`<issue><type>1049088</type><host>https://api.acme.test</host><path>/b</path><severity>High</severity><confidence>Firm</confidence></issue></issues>`
	if _, err := m.ImportBurp(strings.NewReader(report), in); err != nil {
		t.Fatal(err)
	}
	look := func() (nodes []record, hosts []string) {
		for _, f := range (&feed{given: map[string]string{}}).frames(m) {
			for _, r := range f.recs {
				if f.strs[r.aType] == "security_finding" {
					t.Error("what Burp reports is shown as a finding")
				}
				if r.op == opNode && f.strs[r.a] == "Burp reports: SQL injection" && f.strs[r.aType] == "vulnerability" {
					nodes = append(nodes, r)
				}
				if r.op == opEdge && f.strs[r.b] == "Burp reports: SQL injection" {
					hosts = append(hosts, f.strs[r.a])
				}
			}
		}
		return nodes, hosts
	}
	nodes, hosts := look()
	if slices.Sort(hosts); len(nodes) != 1 || nodes[0].state != hypothesis || nodes[0].status != active || strings.Join(hosts, " ") != "api.acme.test app.acme.test" {
		t.Fatalf("nodes %+v on %v", nodes, hosts)
	}
	if m.Marks(time.Time{}, in)["app.acme.test"]&recon.Finding != 0 {
		t.Error("the host counts as one with a finding")
	}
	for _, l := range m.Leads {
		if l.Reported() != "" {
			if err := m.Judge(l.ID, "no", "", "the parameter is not used in a query"); err != nil {
				t.Fatal(err)
			}
		}
	}
	if nodes, _ = look(); len(nodes) != 1 || nodes[0].status != refuted {
		t.Errorf("every lead is closed: %+v", nodes)
	}
}

// A host hangs on the name above it, also on one that no source gave; what isn't theirs stays refuted.
func TestFeedFollowsNames(t *testing.T) {
	m, err := recon.Open(t.TempDir(), "acme.test")
	if err != nil {
		t.Fatal(err)
	}
	m.Record("recon_lookup", "subdomains acme.test", "subfinder", "ok", "x", []recon.Fact{
		{From: "acme.test", Rel: "subdomain", To: "admin.support.acme.test", Kind: "host"}, {From: "acme.test", Rel: "subdomain", To: "support.acme.test", Kind: "host"},
		{From: "acme.test", Rel: "certificate names", To: "admin.support.acme.test", Kind: "host"}, {From: "acme.test", Rel: "subdomain", To: "x.y.acme.test", Kind: "host"},
		{From: "acme.test", Rel: "mail sender", To: "vendor.test", Kind: "domain"}})
	for _, a := range m.Assets {
		if a.Name == "vendor.test" {
			a.Own, a.Why = recon.No, "a vendor"
		}
	}
	up := map[string]string{}
	for _, f := range (&feed{given: map[string]string{}}).frames(m) {
		for _, r := range f.recs {
			a, b := f.strs[r.a], f.strs[r.b]
			if r.op == opEdge && strings.HasSuffix(b, ".acme.test") {
				if up[b] != "" && up[b] != a {
					t.Errorf("%s hangs on %s and on %s", b, up[b], a)
				}
				up[b] = a
			}
			if (r.op == opNode || r.op == opProp) && a == "vendor.test" && r.status != refuted {
				t.Error("vendor.test isn't theirs")
			}
			if r.op == opNode && a == "y.acme.test" && r.state != inferred {
				t.Error("no source gave y.acme.test")
			}
		}
	}
	for b, a := range map[string]string{"admin.support.acme.test": "support.acme.test", "support.acme.test": "acme.test", "x.y.acme.test": "y.acme.test", "y.acme.test": "acme.test"} {
		if up[b] != a {
			t.Errorf("%s hangs on %q", b, up[b])
		}
	}
}

// What the agent works on beats until the job ends, its calls are listed, and what it asked for and proved is there.
func TestLive(t *testing.T) {
	if _, err := exec.LookPath("osm-graph"); err != nil {
		t.Skip("osm-graph is not in the PATH")
	}
	dir := t.TempDir()
	m, err := recon.Open(dir, "acme.test")
	if err != nil {
		t.Fatal(err)
	}
	m.Record("recon_lookup", "subdomains acme.test", "subfinder", "ok", "x", []recon.Fact{{From: "acme.test", Rel: "subdomain", To: "a.acme.test", Kind: "host"}})
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	stop, err := start(folder(m.File()), false)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := &conn{path: filepath.Join(folder(m.File()), "sock")}
	defer c.close()
	go watch(ctx, c, m.File(), time.Time{}, Chat{})
	until := func(what string, ok func(nodes, live uint32, text string) bool) {
		t.Helper()
		for begun := time.Now(); ; time.Sleep(20 * time.Millisecond) {
			k, b, err := c.call(kindAsk, ask(0, 0, 10, 0))
			if err != nil || k != kindScene {
				t.Fatal(k, err)
			}
			if ok(binary.LittleEndian.Uint32(b[28:]), binary.LittleEndian.Uint32(b[112:]), string(b)) {
				t.Logf("%s after %v", what, time.Since(begun).Round(10*time.Millisecond))
				return
			}
			if time.Since(begun) > 5*time.Second {
				t.Fatalf("not seen: %s", what)
			}
		}
	}
	until("the map", func(n, live uint32, _ string) bool { return n == 2 && live == 0 })
	var l Live
	end := l.Begin(m, "http_request", `{"method":"GET","url":"https://a.acme.test/admin?token=hush"}`)
	until("the beat", func(_, live uint32, s string) bool {
		return live == 1 && strings.Contains(s, "GET https://a.acme.test/admin") && strings.Contains(s, "...")
	})
	m.Record("http_request", "curl -s -i -X GET https://a.acme.test/admin?token=hush", "http_request", "ok", "HTTP/2 403 \nserver: x", nil)
	m.Keep("a.acme.test", "anybody reads /admin", "it answered", true)
	m.Save()
	end("HTTP/2 403 \nserver: x")
	until("the page and the finding", func(n, live uint32, s string) bool { return n == 4 && live == 2 && strings.Contains(s, "-> 403") })
	k, b, err := c.call(2, []byte("\x05\x00\x00\x00nodes"))
	if err != nil || k != 0x82 || !strings.Contains(string(b), `"https://a.acme.test/admin"`) || !strings.Contains(string(b), "anybody reads /admin") || strings.Contains(string(b), "hush") {
		t.Errorf("%x %s", k, b)
	}
	l.Idle()
	until("the end", func(_, live uint32, _ string) bool { return live == 0 })
}

// The engine of an older osm is replaced; one that ends with the osm that started it is started again.
func TestEngineOfAnotherOsm(t *testing.T) {
	exe, err := exec.LookPath("osm-graph")
	if err != nil {
		t.Skip("osm-graph is not in the PATH")
	}
	dir := t.TempDir()
	m, err := recon.Open(dir, "acme.test")
	if err == nil {
		err = m.Save()
	}
	if err != nil {
		t.Fatal(err)
	}
	// An older one: the same program with another number in its answers.
	b, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	number := binary.LittleEndian.AppendUint32(nil, sceneMagic)
	if !bytes.Contains(b, number) && runtime.GOARCH != "amd64" {
		t.Skip("only x86-64 code holds the number as four bytes in a row")
	}
	if !bytes.Contains(b, number) {
		t.Fatal("sceneMagic isn't the engine's kSceneMagic")
	}
	old := filepath.Join(t.TempDir(), "osm-graph-old")
	os.WriteFile(old, bytes.ReplaceAll(b, number, []byte("OGS\x01")), 0o700)
	home := folder(m.File())
	os.MkdirAll(home, 0o700)
	run := func(p string) (*exec.Cmd, chan struct{}) {
		c, over := exec.Command(p, "serve", home), make(chan struct{})
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		go func() { c.Wait(); close(over) }()
		t.Cleanup(func() { c.Process.Kill(); <-over })
		return c, over
	}
	until := func(what string, ok func() bool) {
		t.Helper()
		for i := 0; !ok(); i++ {
			if i == 500 {
				t.Fatal("not seen: " + what)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	sock := filepath.Join(home, "sock")
	_, over := run(old)
	until("the old engine", func() bool { runs, pid := speaks(sock); return runs && pid != 0 })
	stop, err := start(home, false)
	if err != nil {
		t.Fatal(err)
	}
	<-over
	if runs, pid := speaks(sock); !runs || pid != 0 {
		t.Fatal("the old engine wasn't replaced")
	}
	stop()

	other, over := run(exe)
	until("the other engine", func() bool { runs, _ := speaks(sock); return runs })
	ctx, cancel := context.WithCancel(context.Background())
	ready, shown := make(chan bool, 1), make(chan error, 1)
	go func() { shown <- Show(ctx, dir, "acme.test", Chat{}, func(string, bool) { ready <- true }) }()
	<-ready
	other.Process.Signal(os.Interrupt)
	<-over
	until("an engine of our own", func() bool { runs, _ := speaks(sock); return runs })
	cancel()
	if err := <-shown; err != nil {
		t.Fatal(err)
	}
	if runs, _ := speaks(sock); runs {
		t.Error("our engine goes on after the graph was closed")
	}
}

func TestShow(t *testing.T) {
	if _, err := exec.LookPath("osm-graph"); err != nil {
		t.Skip("osm-graph is not in the PATH")
	}
	dir := t.TempDir()
	if err := Show(context.Background(), dir, "nobody.test", Chat{}, nil); err == nil || !strings.Contains(err.Error(), "/recon") {
		t.Fatal(err)
	}
	m, err := recon.Open(dir, "acme.test")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready, over := make(chan string, 1), make(chan error, 1)
	wished := make(chan string, 1)
	visited := filepath.Join(dir, "acme.test.graph", "visited")
	os.MkdirAll(filepath.Dir(visited), 0o700)
	os.WriteFile(visited, nil, 0o600)
	os.Chtimes(visited, time.Time{}, time.Now().Add(-time.Hour)) // so all of this is new
	chat := Chat{Scope: func() (string, func(string) bool) { return "a", func(n string) bool { return n == "a.acme.test" } },
		Do: func(job, kind, name string) { wished <- job + " " + kind + " " + name }}
	go func() { over <- Show(ctx, dir, "acme.test", chat, func(u string, _ bool) { ready <- u }) }()
	var url string
	select {
	case url = <-ready:
	case err := <-over:
		t.Fatal(err)
	}
	get := func(method, url, host string, body []byte) (int, []byte) {
		r, _ := http.NewRequest(method, url, bytes.NewReader(body))
		if host != "" {
			r.Host = host
		}
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, b
	}
	nodes := func() uint32 {
		code, b := get("POST", url+"scene", "", ask(0, 0, 10, 0))
		if code != 200 || len(b) < 112 {
			t.Fatalf("%d %q", code, b)
		}
		return binary.LittleEndian.Uint32(b[28:])
	}
	until := func(n uint32) {
		t.Helper()
		for i := 0; nodes() != n; i++ {
			if i == 100 {
				t.Fatalf("%d nodes, not %d", nodes(), n)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	until(1)
	m.Record("recon_lookup", "subdomains acme.test", "subfinder", "ok", "x", []recon.Fact{{From: "acme.test", Rel: "subdomain", To: "a.acme.test", Kind: "host"},
		{From: "acme.test", Rel: "subdomain", To: "b.acme.test", Kind: "host"}})
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	until(3) // it grows while somebody looks

	// The page finds a host by a part of its name, sees what is new, and asks for a test of what is in the scope.
	const pick, picked, foundAt, canAt, freshAt = 48, 64, 152, 156, 160
	find := func(name string, flags uint32) []byte {
		code, b := get("POST", url+"scene", "", append(ask(0, 0, 10, flags), name...))
		if code != 200 || binary.LittleEndian.Uint32(b[foundAt:]) != 1 {
			t.Fatalf("%s: %d %q", name, code, b)
		}
		return b
	}
	const test, next, names, shared, known = 1 << 16, 1 << 17, 1 << 25, 1 << 26, 1 << 27
	const quiet = names | shared | known
	for i := 0; binary.LittleEndian.Uint32(find("a.ac", 0)[freshAt:]) != 3; i++ {
		if i == 100 {
			t.Fatal("nothing is new")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if b := find("b.ac", next); binary.LittleEndian.Uint32(b[canAt:]) != quiet || !bytes.Contains(b, []byte("not in the scope")) {
		t.Errorf("%q", b)
	}
	b := find("a.ac", next)
	if can := binary.LittleEndian.Uint32(b[canAt:]); can&test == 0 || can&quiet != quiet || can>>30 != 0 {
		t.Errorf("%q", b)
	}
	q := ask(0, 0, 10, test)
	copy(q[pick:], b[picked:picked+8])
	if code, _ := get("POST", url+"scene", "", q); code != 200 {
		t.Fatal(code)
	}
	select {
	case s := <-wished:
		if s != "test subdomain a.acme.test" {
			t.Error(s)
		}
	case <-time.After(5 * time.Second):
		t.Error("the wish never came")
	}

	root := url[:strings.Index(url[7:], "/")+7]
	for _, c := range []struct {
		method, url, host string
		body              []byte
		want              int
	}{{"GET", url, "", nil, 200}, {"GET", url + "graph.wasm", "", nil, 200}, {"GET", url, "evil.test", nil, 403}, {"POST", root + "/scene", "", ask(0, 0, 10, 0), 404},
		{"GET", root + "/", "", nil, 404}, {"POST", url + "scene", "", []byte("x"), 400}, {"POST", url + "scene", "", append(ask(0, 0, 10, 0), make([]byte, 65)...), 400}, {"POST", url + "scene", "", ask(0, 0, math.NaN(), 0), 502}, {"GET", url + "scene", "", nil, 404}} {
		if code, _ := get(c.method, c.url, c.host, c.body); code != c.want {
			t.Errorf("%s %s host %q: %d, not %d", c.method, c.url, c.host, code, c.want)
		}
	}
	cancel()
	if err := <-over; err != nil {
		t.Fatal(err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "acme.test.graph", "sock")); len(left) > 0 {
		t.Error("the engine still runs")
	}
}

// The test graph needs no investigation, and leaves nothing behind.
func TestShowTheTestGraph(t *testing.T) {
	if _, err := exec.LookPath("osm-graph"); err != nil {
		t.Skip("osm-graph is not in the PATH")
	}
	defer func(n int) { testNodes = n }(testNodes)
	testNodes = 2000
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready, over := make(chan string, 1), make(chan error, 1)
	go func() { over <- Show(ctx, dir, Test, Chat{}, func(u string, _ bool) { ready <- u }) }()
	select {
	case u := <-ready:
		res, err := http.Post(u+"scene", "", bytes.NewReader(ask(0, 0, 10, 0)))
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if len(b) < 112 || binary.LittleEndian.Uint32(b[28:]) != 2000 || binary.LittleEndian.Uint32(b[32:]) < 10000 {
			t.Errorf("%d bytes, not a graph of 2000 nodes and 10000 edges", len(b))
		}
	case err := <-over:
		t.Fatal(err)
	}
	cancel()
	if err := <-over; err != nil {
		t.Fatal(err)
	}
	if left, _ := os.ReadDir(dir); len(left) > 0 {
		t.Error("left behind: ", left)
	}
}

func TestTunnel(t *testing.T) {
	const page = "http://127.0.0.1:4100/key/"
	for _, c := range []struct{ ssh, display, want string }{
		{"", ":0", ""}, // at home
		{"", "", "@YOUR-SERVER"},
		{"198.51.100.7 5000 203.0.113.9 22", "localhost:10.0", "ssh -N -L 4100:127.0.0.1:4100 "},
		{"198.51.100.7 5000 203.0.113.9 22", "", "@203.0.113.9"},
		{"198.51.100.7 5000 203.0.113.9 2222", "", "ssh -N -p 2222 -L 4100:"},
		{"198.51.100.7 5000 10.0.0.4 22", "", "@YOUR-SERVER"}, // a cloud's inner address
	} {
		t.Setenv("SSH_CONNECTION", c.ssh)
		t.Setenv("SSH_TTY", "")
		t.Setenv("DISPLAY", c.display)
		if got := Tunnel(page); !strings.Contains(got, c.want) || (c.want == "") != (got == "") {
			t.Errorf("%+v: %q", c, got)
		}
	}
}

// The scope's hosts are in the picture before anybody looked at them, and what the map knows of them wins.
func TestWithScope(t *testing.T) {
	m, err := recon.Open(t.TempDir(), "acme.test")
	if err != nil {
		t.Fatal(err)
	}
	withScope(m, "acme.test,*.acme.test,app.acme.test,api.shop.test,192.0.2.0/24,!blog.acme.test,127.0.0.0/8,::1,localhost")
	got := []string{}
	for _, a := range m.Assets {
		got = append(got, a.Kind+" "+a.Name+" "+a.Own+" "+a.Why)
	}
	want := []string{"domain acme.test seed you named it", "host app.acme.test seed in the scope", "host api.shop.test seed in the scope", "range 192.0.2.0/24 seed in the scope", "domain shop.test maybe "}
	if !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
}

func TestThePageExportsAndImports(t *testing.T) {
	ask := func(g *Graph, method, path, body string) (int, string, string) {
		w := httptest.NewRecorder()
		g.Handler().ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)))
		return w.Code, w.Body.String(), w.Header().Get("Content-Disposition")
	}
	dir := t.TempDir()
	m, err := recon.Open(dir, "acme.test")
	if err != nil {
		t.Fatal(err)
	}
	m.Record("request_as", "curl -H 'Cookie: sid=SECRETCOOKIE' https://a.acme.test/api?key=SECRETKEY", "request_as", "ok", "HTTP/2 200", []recon.Fact{{To: "a.acme.test", Kind: "host", Note: "token: SECRETNOTE"}})
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	g := &Graph{dir: dir, target: "acme.test"}
	var file string
	for as, name := range map[string]string{"json": "acme.test.osm.json", "md": "acme.test.md", "csv": "acme.test-hosts.csv"} {
		code, body, how := ask(g, "GET", "/export?as="+as, "")
		if code != 200 || how != `attachment; filename="`+name+`"` || !strings.Contains(body, "a.acme.test") || strings.Contains(body, "SECRET") {
			t.Errorf("%s: %d %s\n%s", as, code, how, body)
		}
		if as == "json" {
			file = body
		}
	}
	if code, _, _ := ask(g, "GET", "/export?as=../../x", ""); code != 400 {
		t.Error("another kind of export:", code)
	}
	other := t.TempDir()
	if m, err = recon.Open(other, "acme.test"); err != nil {
		t.Fatal(err)
	}
	g = &Graph{dir: other, target: "acme.test"}
	if code, body, _ := ask(g, "POST", "/import?name=ann.osm.json", file); code != 200 || !strings.Contains(body, "imported from ann.osm.json: 1 new assets") {
		t.Error(code, body)
	}
	if m, _ = recon.Open(other, "acme.test"); !m.Known("a.acme.test") {
		t.Error("the host is not in the map that took the file in")
	}
	if code, body, _ := ask(g, "POST", "/import", "no map"); code != 400 || !strings.Contains(body, "no map of osm") {
		t.Error(code, body)
	}
	if code, _, _ := ask(&Graph{}, "POST", "/import", file); code != 404 { // the made-up graph
		t.Error(code)
	}
}

func TestThePageTakesInBurpsItems(t *testing.T) {
	dir := t.TempDir()
	m, err := recon.Open(dir, "acme.test")
	if err != nil {
		t.Fatal(err)
	}
	g := &Graph{dir: dir, target: "acme.test", scope: func() (string, func(string) bool) {
		return "app.acme.test", func(h string) bool { return h == "app.acme.test" }
	}}
	file := "\ufeff\n" + `<?xml version="1.0" encoding="ISO-8859-1"?><items burpVersion="2026.1"><item><url><![CDATA[https://app.acme.test/api/users?id=7]]></url><method><![CDATA[GET]]></method>` +
		`<request base64="false"><![CDATA[Cookie: sid=SECRET]]></request><status>200</status><mimetype>JSON</mimetype></item>` +
		`<item><url><![CDATA[https://cdn.other.test/x.js]]></url><method><![CDATA[GET]]></method><status>200</status></item></items>`
	w := httptest.NewRecorder()
	g.Handler().ServeHTTP(w, httptest.NewRequest("POST", "/import?name=acme.xml", strings.NewReader(file)))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "imported from Burp: 1 addresses on 1 hosts; 1 hosts are not in your scope: the graph shows them dark, without their addresses (cdn.other.test)") {
		t.Fatal(w.Code, w.Body.String())
	}
	if m, _ = recon.Open(dir, "acme.test"); !m.Known("app.acme.test") || m.Known("cdn.other.test") {
		t.Error("the host in the scope must be in the map as the user's, the other one not")
	}
	b, _ := os.ReadFile(m.File())
	if strings.Contains(string(b), "SECRET") {
		t.Error("the session came into the map")
	}
	// Burp's project file itself: the same, and no copy of it stays behind
	file2, err := os.ReadFile("../recon/testdata/acme.burp")
	if err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	g.Handler().ServeHTTP(w, httptest.NewRequest("POST", "/import?name=acme.burp", bytes.NewReader(file2)))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "imported from Burp: 3 addresses on 1 hosts; 1 hosts are not in your scope") {
		t.Fatal(w.Code, w.Body.String())
	}
	// over a real connection, with the zeros that follow in Burp's own files: the answer must arrive
	srv := httptest.NewServer(g.Handler())
	defer srv.Close()
	res, err := http.Post(srv.URL+"/import?name=acme.burp", "application/octet-stream", io.MultiReader(bytes.NewReader(file2), bytes.NewReader(make([]byte, 8<<20))))
	if err != nil {
		t.Fatal("a file with zeros after it:", err)
	}
	if said, _ := io.ReadAll(res.Body); res.StatusCode != 200 || !strings.Contains(string(said), "imported from Burp: 3 addresses") {
		t.Error(res.StatusCode, string(said))
	}
	res.Body.Close()
	if left, _ := filepath.Glob(filepath.Join(dir, "burp-*")); len(left) > 0 {
		t.Error("left behind:", left)
	}
	w = httptest.NewRecorder()
	g.Handler().ServeHTTP(w, httptest.NewRequest("POST", "/import?name=cut.burp", bytes.NewReader(file2[:500])))
	if w.Code != 400 || !strings.Contains(w.Body.String(), "breaks off") {
		t.Error("a cut project file:", w.Code, w.Body.String())
	}
	m, _ = recon.Open(dir, "acme.test")
	b, _ = os.ReadFile(m.File())
	if strings.Contains(string(b), "SECRET") || !strings.Contains(string(b), "POST http://app.acme.test:8080/login 302") {
		t.Error("the project file: a session came in, or its addresses did not")
	}
	// the list of a picked host: what Burp saw with method and status, and of osm's own request only the page
	m.Record("http_request", "GET https://app.acme.test/account?token=SECRET9", "http_request", "ok", "HTTP/1.1 200 OK", nil)
	ask := func(pick string) string {
		g.mu.Lock()
		g.pick = pick
		g.mu.Unlock()
		w := httptest.NewRecorder()
		g.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/endpoints", nil))
		return w.Body.String()
	}
	m.Save()
	if got := ask("subdomain\tapp.acme.test"); !strings.HasPrefix(got, "app.acme.test\n") || !strings.Contains(got, "GET\t/api/users?id=\t200\tJSON\n") || !strings.Contains(got, "POST\thttp://app.acme.test:8080/login\t302\t\n") || !strings.Contains(got, "\t/account\t\t\n") || strings.Contains(got, "SECRET") || strings.Contains(got, "cdn.other") {
		t.Errorf("the endpoints of the host:\n%s", got)
	}
	if got := ask("url\thttps://app.acme.test/api/users"); !strings.HasPrefix(got, "app.acme.test\n") {
		t.Errorf("a page picked: the list is its host's:\n%s", got)
	}
	for _, none := range []string{"", "\t", "security_finding\tSQL injection in /x", "subdomain\tcdn.other.test"} {
		if got := ask(none); strings.Count(got, "\n") != 1 {
			t.Errorf("picked %q:\n%s", none, got)
		}
	}
	// and its addresses hang on the host in the graph
	var pages []string
	for _, s := range m.Steps {
		pages = append(pages, pagesOf(s)...)
	}
	if !slices.Contains(pages, "https://app.acme.test/api/users?id=") {
		t.Error("pages:", pages)
	}
}

// Burp's file in an empty graph: the user says whose hosts are the target's, and those come in with their pages.
func TestBurpInAnEmptyGraph(t *testing.T) {
	dir, took := t.TempDir(), ""
	g := &Graph{dir: dir, took: func(s string) { took = s }, scope: func() (string, func(string) bool) { return "127.0.0.1", func(string) bool { return false } }}
	item := func(u string) string {
		return "<item><url>" + u + "</url><method>GET</method><status>200</status></item>"
	}
	file := "<items>" + item("https://fonts.googleapis.com/a") + item("https://fonts.googleapis.com/b") + item("https://fonts.googleapis.com/c") +
		item("https://app.acme.test/x") + item("https://www.acme.test/y") + item("http://10.0.0.5/z") + item("https://shop.other.test/") + "</items>"
	post := func(own string) (int, string) {
		w := httptest.NewRecorder()
		g.Handler().ServeHTTP(w, httptest.NewRequest("POST", "/import?name=a.xml"+own, strings.NewReader(file)))
		return w.Code, strings.TrimSpace(w.Body.String())
	}
	if code, said := post(""); code != 409 || said != `[{"Name":"acme.test","Items":2},{"Name":"10.0.0.5","Items":1},{"Name":"other.test","Items":1},{"Name":"googleapis.com","Items":3}]` {
		t.Fatal(code, said)
	}
	if code, _ := post("&own=../x"); code != 400 {
		t.Error("a name that is none:", code)
	}
	if left, _ := os.ReadDir(dir); len(left) > 0 || took != "" {
		t.Error("asking left something behind:", left, took)
	}
	if code, said := post("&own=acme.test&own=10.0.0.5"); code != 200 || !strings.Contains(said, "3 addresses on 3 hosts; 2 hosts are not in your scope") || took != "acme.test" {
		t.Fatal(code, said, took)
	}
	m, err := recon.Open(dir, "acme.test")
	if err != nil || !m.Ours("app.acme.test") || !m.Ours("10.0.0.5") || m.Known("shop.other.test") || m.Known("fonts.googleapis.com") {
		t.Error("whose is whose:", err, m.View(2000))
	}
}
