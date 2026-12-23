package tools

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNucleiPick(t *testing.T) {
	for check, want := range map[string]string{
		"site": "-tags exposure", "inputs": "-dast", "wordpress,cve": "-tags wordpress,cve", "cve-2021-41773": "-id CVE-2021-41773",
	} {
		f, err := nucleiPick(check)
		if s := strings.Join(f, " "); err != nil || !strings.Contains(s, want) || !strings.Contains(s, "dos,intrusive") || !strings.Contains(s, "default-login") {
			t.Errorf("%s: %v %v", check, f, err)
		}
	}
	if f, _ := nucleiPick("default-login"); strings.Count(strings.Join(f, " "), "default-login") != 1 {
		t.Errorf("asked for by name, yet excluded: %v", f)
	}
	for _, bad := range []string{"dos", "wordpress,DOS", "-code", "a b", "x;y", "CVE-2021-1,wordpress"} {
		if f, err := nucleiPick(bad); err == nil {
			t.Errorf("%q gave %v", bad, f)
		}
	}
}

func TestNucleiReport(t *testing.T) {
	const info, crit = "[tech] [http] [info] http://a.test", "[sqli] [http] [critical] http://a.test/?q=1' [\"ERR\"]"
	stats := "[0:00:10] | Templates: 5 | Hosts: 1 | RPS: 9 | Matched: 1 | Errors: 2 | Requests: 40/90 (44%)\n"
	hosts := []string{"a.test:80"}
	got := nucleiReport(info+"\n"+crit+"\n"+crit+"\n[INF] Skipped a.test:5814 from\n"+stats+"[INF] Scan completed in 10s. 2 matches found.", hosts, time.Second)
	if l := strings.Split(got, "\n"); len(l) != 3 || l[1] != crit || l[2] != info || !strings.Contains(l[0], "2 matches") || strings.Contains(got, "NOT") {
		t.Errorf("done scan:\n%s", got)
	}
	for raw, want := range map[string]string{
		info + "\n" + stats: "NOT FINISHED",
		"[FTL] Could not run nuclei: no templates provided for scan": "DID NOT RUN",
		"": "DID NOT RUN",
		"[0:00:03] | Errors: 50 | Requests: 55/90 (61%)\n[INF] Scan completed":   "MOST REQUESTS FAILED",
		stats + "[INF] Skipped a.test:80 from target list\n[INF] Scan completed": "GAVE UP ON a.test:80",
	} {
		if got := nucleiReport(raw, hosts, time.Second); !strings.Contains(got, want) {
			t.Errorf("%q gave:\n%s", raw, got)
		}
	}
}

// A stand-in for nuclei prints how it was called: the scope, the program's rules and the login must reach it, and the
// login must not come back to the model.
func TestNucleiKeepsTheRules(t *testing.T) {
	needNet(t)
	tl := newTools(t, true)
	os.WriteFile(filepath.Join(tl.Box.Dir, "nuclei"), []byte("#!/bin/bash\necho \"[args] [http] [low] $* $(ls ~/nuclei-templates)\"\n"), 0o755)
	templates := t.TempDir()
	os.WriteFile(filepath.Join(templates, "mine.yaml"), nil, 0o644)
	t.Setenv("PATH", tl.Box.Dir+":"+os.Getenv("PATH"))
	t.Setenv("NUCLEI_TEMPLATES_DIR", templates)
	tl.Extra = &Extra{Rate: 7, Headers: map[string]string{"X-Bug-Bounty": "me"}, Accounts: map[string]Account{"bob": {Headers: map[string]string{"Cookie": "sid=12345678"}}}}
	if out := call(tl, "nuclei", map[string]string{"url": "http://127.0.0.1/", "check": "site"}).Out; !strings.Contains(out, "not loaded") {
		t.Error(out)
	}
	call(tl, "load", map[string]string{"name": "nuclei"})
	out := call(tl, "nuclei", map[string]string{"url": "http://127.0.0.1/?a=1 http://localhost/?b=2", "check": "inputs", "account": "bob"}).Out
	for _, want := range []string{"-rl 7", "X-Bug-Bounty: me", "Cookie: [bob's Cookie]", "-dr", "-ni", "-u http://localhost/?b=2", "mine.yaml"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in %s", want, out)
		}
	}
	if strings.Contains(out, "12345678") {
		t.Error("the login came back: " + out)
	}
	for _, a := range []map[string]string{
		{"url": "http://127.0.0.1/?a=1 http://example.com/?a=1", "check": "inputs"},
		{"url": "http://127.0.0.1/", "check": "inputs"}, {"url": "", "check": "site"}, {"url": "http://127.0.0.1/", "check": "dos"},
	} {
		if r := call(tl, "nuclei", a); r.Ran {
			t.Errorf("%v ran: %s", a, r.Out)
		}
	}
}
