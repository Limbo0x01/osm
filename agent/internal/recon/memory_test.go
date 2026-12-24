package recon

import (
	"fmt"
	"strings"
	"sync"
	"testing"
)

func TestTheMapRemembersWork(t *testing.T) {
	dir := t.TempDir()
	m, err := Open(dir, "acme.test")
	if err != nil {
		t.Fatal(err)
	}
	m.Record("recon_lookup", "subdomains acme.test", "subfinder", "ok", "x", []Fact{{To: "a.acme.test", Kind: "host", Note: "nginx 1.18"}, {To: "b.acme.test", Kind: "host"}})
	from := m.Count()
	for range 2 {
		m.Record("http_request", "curl -s -i -m 20 -X GET https://a.acme.test/admin", "http_request", "ok", "HTTP/2 403 \nserver: x\n\nkeep out", nil)
	}
	if got := m.Touched(from); len(got) != 1 || got[0] != "a.acme.test" {
		t.Error(got)
	}
	m.Keep("a.acme.test", "XSS in /q", "the script ran", true)
	for i := range 5 {
		m.Keep("a.acme.test", fmt.Sprintf("conclusion %d", i), "", false)
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	if m, err = Open(dir, "acme.test"); err != nil {
		t.Fatal(err)
	}
	about := m.About("a.acme.test")
	for _, want := range []string{"PROVEN", "XSS in /q. the script ran", "conclusion 4", "conclusion 2", "step 3: http_request GET https://a.acme.test/admin -> 403"} {
		if !strings.Contains(about, want) {
			t.Errorf("no %q in\n%s", want, about)
		}
	}
	if strings.Contains(about, "conclusion 1") || strings.Count(about, "/admin") != 1 {
		t.Error(about)
	}
	if s := m.About("acme.test"); !strings.Contains(s, "worked on before: a.acme.test") {
		t.Error(s)
	}
	if s := m.Search("NGINX"); !strings.Contains(s, "a.acme.test: nginx 1.18") || strings.Contains(s, "b.acme.test") {
		t.Error(s)
	}
	if s := m.Search("keep out"); !strings.Contains(s, "step 3") || !strings.Contains(m.Answer(3), "keep out") {
		t.Error(s)
	}
	if s := m.Search("gopher"); !strings.HasPrefix(s, "nothing") {
		t.Error(s)
	}
}

// Several osms work on one target: nobody's save drops what another found.
func TestTwoSessionsShareAMap(t *testing.T) {
	dir := t.TempDir()
	var ms [3]*Map
	for i := range ms {
		var err error
		if ms[i], err = Open(dir, "acme.test"); err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	for i, m := range ms {
		wg.Add(1)
		go func(i int, m *Map) {
			defer wg.Done()
			for n := range 20 {
				h := fmt.Sprintf("h%d-%d.acme.test", i, n)
				step, _ := m.Record("run_shell", "curl https://"+h, "run_shell", "ok", h, []Fact{{From: "acme.test", Rel: "subdomain", To: h, Kind: "host"}})
				m.Keep(h, "seen "+h, "", false)
				if m.Steps[step-1].Out != h {
					t.Errorf("step %d is another's", step)
				}
				if err := m.Save(); err != nil {
					t.Error(err)
				}
			}
		}(i, m)
	}
	wg.Wait()
	m, err := Open(dir, "acme.test")
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Steps) != 60 || len(m.Memory) != 60 || len(m.Links) != 60 || len(m.Assets) != 61 {
		t.Fatalf("%d steps, %d notes, %d links, %d assets", len(m.Steps), len(m.Memory), len(m.Links), len(m.Assets))
	}
	for i, s := range m.Steps {
		if s.ID != i+1 {
			t.Fatalf("step %d has the number %d", i+1, s.ID)
		}
	}
	for _, l := range m.Links {
		if m.Steps[l.Step-1].Out != l.To {
			t.Fatalf("%+v names another step: %+v", l, m.Steps[l.Step-1])
		}
	}
	// A lead that another osm closed is closed here too, once.
	a, b := ms[0], ms[1]
	l, _ := a.Suppose("they run a second shop", "acme.test")
	a.Save()
	b.Save()
	for _, x := range b.Leads {
		if x.Why == l.Why {
			b.Judge(x.ID, "no", "", "it is somebody else's")
		}
	}
	b.Save()
	if a.Save(); l.State != "no" || l.Result == "" {
		t.Errorf("%+v", l)
	}
}
