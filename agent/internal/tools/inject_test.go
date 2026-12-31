package tools

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// holes starts bench/holes.py, a shop with injections and a safe twin of each.
func holes(t *testing.T, args ...string) string { return practice(t, "holes.py", args...) }

// practice starts an app of bench/ on a free port.
func practice(t *testing.T, file string, args ...string) string {
	needNet(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	c := exec.Command("python3", append([]string{"../../../bench/" + file, addr[strings.LastIndex(addr, ":")+1:]}, args...)...)
	var out bytes.Buffer
	c.Stdout, c.Stderr = &out, &out
	if err := c.Start(); err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { c.Process.Kill(); c.Wait() })
	for i := 0; i < 100; i++ {
		if r, err := http.Get("http://" + addr); err == nil {
			io.Copy(io.Discard, r.Body)
			r.Body.Close()
			return "http://" + addr
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal(file+" didn't start: ", out.String())
	return ""
}

func TestProveInjection(t *testing.T) {
	t.Parallel()
	for _, x := range []struct{ kind, path, want string }{
		{"sql", "/items?q=pen{{osm}}", "SQL injection: anonymous"}, {"sql", "/stock?id=1{{osm}}", "SQL injection: anonymous"},
		{"file", "/doc?name={{osm}}", "File reading: anonymous"}, {"command", "/tools/resolve?host=localhost{{osm}}", "Command execution: anonymous"},
		{"command", "/convert?name=terms.txt{{osm}}", "as long as osm says"},
		{"template", "/card?name=Ann{{osm}}", "Template injection: anonymous"}, {"template", "/help?topic=orders{{osm}}", ""},
		{"sql", "/price?id=1{{osm}}", ""}, {"file", "/help?topic={{osm}}", ""}, {"command", "/help?topic=orders{{osm}}", ""},
	} {
		for _, safe := range []bool{false, true} {
			t.Run(strings.TrimSuffix(x.kind+x.path, "{{osm}}")+map[bool]string{true: " safe"}[safe], func(t *testing.T) {
				t.Parallel()
				base := holes(t, map[bool]string{true: "safe", false: "open"}[safe])
				tl := newTools(t, true)
				tl.Extra = &Extra{}
				call(tl, "load", map[string]string{"name": "proofs"})
				r := call(tl, "prove_injection", map[string]string{"kind": x.kind, "account": anonymous, "url": base + x.path})
				want := x.want != "" && !safe
				if r.Verdict == nil || r.Verdict.OK != want || want && !strings.Contains(r.Out, x.want) {
					t.Errorf("%s: %s", x.path, r.Out)
				}
			})
		}
	}
}

func TestProveInjectionInASortOrder(t *testing.T) {
	t.Parallel()
	for _, safe := range []string{"open", "safe"} {
		base := practice(t, "clinic.py", `{"a":{"id":1,"name":"alice","email":"a@mail.test","address":"1 Elm"}}`, t.TempDir(), safe)
		tl := newTools(t, true)
		tl.Extra = &Extra{Accounts: map[string]Account{"alice": {Headers: map[string]string{"Authorization": "Bearer a"}}}}
		call(tl, "load", map[string]string{"name": "proofs"})
		for path, open := range map[string]bool{"/api/doctors?sort=city{{osm}}": true, "/api/pharmacies?sort=city{{osm}}": false} {
			r := call(tl, "prove_injection", map[string]string{"kind": "sql", "account": "alice", "url": base + path})
			if r.Verdict == nil || r.Verdict.OK != (open && safe == "open") {
				t.Errorf("%s, %s: %s", safe, path, r.Out)
			}
		}
	}
}

func TestProveInjectionRefuses(t *testing.T) {
	tl := newTools(t, true)
	tl.Extra = &Extra{}
	call(tl, "load", map[string]string{"name": "proofs"})
	for _, a := range []map[string]string{
		{"kind": "sql", "url": "http://127.0.0.1:1/?q=1"}, {"kind": "nosql", "url": "http://127.0.0.1:1/?q={{osm}}"},
		{"kind": "sql", "url": "http://127.0.0.1:1/login", "method": "POST", "body": "user=a&password=x{{osm}}"},
		{"kind": "sql", "url": "http://127.0.0.1:1/login", "method": "POST", "body": `{"password": "{{osm}}"}`},
		{"kind": "sql", "url": "http://127.0.0.1:1/orders/pay", "method": "POST", "body": "id=1{{osm}}"}, {"kind": "sql", "url": "http://127.0.0.1:1/orders/1{{osm}}", "method": "DELETE"},
		{"kind": "sql", "url": "http://evil.test/?q={{osm}}"}, {"kind": "sql", "url": "http://127.0.0.1:1/?q={{osm}}", "body": "{{osm}}"},
	} {
		a["account"] = anonymous
		if r := call(tl, "prove_injection", a); r.Ran {
			t.Errorf("%v ran: %s", a, r.Out)
		}
	}
	tl.Plan = true
	if r := call(tl, "prove_injection", map[string]string{"kind": "sql", "account": anonymous, "url": "http://127.0.0.1:1/?q={{osm}}"}); r.Ran {
		t.Error("ran in plan mode")
	}
}
