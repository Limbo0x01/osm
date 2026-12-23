package report

import (
	"encoding/json"
	"strings"
	"testing"

	"osm/internal/blackboard"
	"osm/internal/evidence"
)

func TestReportFromTheLog(t *testing.T) {
	st := blackboard.New("", "t", "s", nil)
	add := func(tool, in, out string, claims ...string) {
		e := st.AddExec(tool, in, out, true)
		for _, c := range claims {
			st.Find(evidence.Verdict{Claim: c, OK: true, ExecID: e.ID})
		}
	}
	a, b := "IDOR: alice can read bob's private data at GET http://h:1/api/orders/7/items?v=2", "IDOR: bob can read alice's private data at GET http://h:1/api/orders/6/items?v=2"
	add("request_as", "GET http://h:1/api/orders/{1-9}/items?v=2 as all", "x\n\n[osm] checked:\nPROVEN: "+a+"\n\n--- as alice: BOB-DATA\n\n[osm] checked:\nPROVEN: "+b+"\n\n--- as bob: ALICE-DATA", a, b)
	c := "IDOR: alice can change bob's profile.nick with PATCH http://h:1/api/users/2"
	add("prove_change", "PATCH http://h:1/api/users/2 as alice\n{\"nick\":\"{{osm}}\",\"o\":\"it's\"}\n\nThis changes bob's profile.nick", "PROVEN: "+c+"\nPut back", c)
	d := "Missing login check: anyone can read bob's private data at GET http://h:1/api/export"
	add("prove_access", "x", "PROVEN: "+d+"\n\n```\nin a fence\n```", d)
	for _, c := range []string{"XSS: a script in the address runs for whoever opens GET http://h:1/s?q=%7B%7Bosm%7D%7D",
		"Stored XSS: a script alice puts in POST http://h:1/notes runs for bob at GET http://h:1/notes/1",
		"Server-side request: alice makes the target's server fetch an address of their choice with GET http://h:1/fetch?u={{osm}}", "FLAG{not_a_bug}"} {
		add("prove", "x", "PROVEN: "+c, c)
	}
	st.Find(evidence.Verdict{Claim: "IDOR: x can read y's private data at GET http://h:1/no", Reason: "refused"})

	fs := From(st)
	if len(fs) != 6 || fs[0].Kind != "missing-login-read" || fs[0].Severity != "high" {
		t.Fatalf("%d findings, first %+v", len(fs), fs[0])
	}
	var idor, write Finding
	for _, f := range fs {
		switch f.Kind {
		case "idor-read":
			idor = f
		case "idor-write":
			write = f
		}
		if all := strings.Join(f.Steps, " ") + f.Title + f.Impact; strings.Contains(all, "$") || strings.Contains(all, "  as ") {
			t.Errorf("an unfilled place in %s: %s", f.Kind, all)
		}
	}
	if idor.Where != "GET /api/orders/{id}/items?v={id}" || len(idor.URLs) != 2 || len(idor.Claims) != 2 || !strings.Contains(idor.Evidence, "BOB-DATA") || strings.Contains(idor.Evidence, "ALICE-DATA") {
		t.Errorf("%+v", idor)
	}
	if !strings.Contains(write.Steps[1], `--data-raw '{"nick":"{{osm}}","o":"it'\''s"}' 'http://h:1/api/users/2'`) || !strings.Contains(write.Steps[2], "profile.nick") {
		t.Errorf("%q", write.Steps)
	}
	md, _ := Write("r.md", fs, "v1")
	if s := string(md); !strings.Contains(s, "````\n```\nin a fence\n```\n````") || strings.Count(s, "## Steps to reproduce") != 6 {
		t.Errorf("%s", s)
	}
	raw, err := Write("r.sarif", fs, "v1")
	var s struct {
		Version string
		Runs    []struct {
			Tool struct {
				Driver struct{ Rules []struct{ ID string } }
			}
			Results []struct{ RuleID, Level string }
		}
	}
	if json.Unmarshal(raw, &s) != nil || err != nil || s.Version != "2.1.0" || len(s.Runs[0].Results) != 6 || len(s.Runs[0].Tool.Driver.Rules) != 6 || s.Runs[0].Results[0].Level != "error" {
		t.Errorf("%s", raw)
	}
}
