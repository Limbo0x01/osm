package main

import (
	"encoding/json"
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"osm/internal/tools"
)

// review runs osm -review on src and returns its exit code and what it printed.
func review(t *testing.T, llm, src string, args ...string) (int, []byte) {
	t.Setenv("HOME", t.TempDir())
	oldArgs, oldFlags, oldOut := os.Args, flag.CommandLine, os.Stdout
	defer func() { os.Args, flag.CommandLine, os.Stdout = oldArgs, oldFlags, oldOut }()
	flag.CommandLine = flag.NewFlagSet("osm", flag.ContinueOnError)
	os.Args = append([]string{"osm", "-endpoint", llm + "/v1", "-model", "m1", "-review", src, "-home", t.TempDir(), "-out", t.TempDir()}, args...)
	r, w, _ := os.Pipe()
	os.Stdout = w
	code := run()
	w.Close()
	b, _ := io.ReadAll(r)
	return code, b
}

// Each reader looks for its own kind of bug; a fresh conversation checks what they claim, and both reports come out.
func TestAReviewsReportIsChecked(t *testing.T) {
	for _, c := range []struct {
		name, check, report string
		checked             bool
	}{
		{"checked", reply("Dropped: a.php:7 is behind a login check.", ""), "Dropped: a.php:7 is behind a login check.", true},
		{"check says nothing", reply("", ""), "", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &fakeLLM{replies: []string{reply("a.php:7: anyone can delete files.", ""), reply("a.php:7: anyone can delete files.", ""), reply("a.php:7: anyone can delete files.", ""), c.check, c.check, c.check, c.check, c.check}}
			srv := httptest.NewServer(f)
			defer srv.Close()
			src := t.TempDir()
			os.WriteFile(filepath.Join(src, "a.php"), []byte("<?php\n"), 0o644)
			code, b := review(t, srv.URL, src, "-desc", "attacker: a stranger")
			var got struct {
				Report, Draft string
				Checked       bool
			}
			if err := json.Unmarshal(b, &got); err != nil || code != 0 {
				t.Fatalf("exit %d, %v: %s", code, err, b)
			}
			first := got.Draft
			if !c.checked {
				first = got.Report
			}
			if got.Checked != c.checked || c.checked && got.Report != c.report || strings.Count(first, "anyone can delete files") != 3 || !strings.Contains(first, "# Read for files") {
				t.Fatalf("got %+v", got)
			}
			var tasks string
			for _, b := range f.bodies[:3] {
				m, _ := json.Marshal(b["messages"])
				tasks += string(m)
			}
			for _, r := range readers {
				if strings.Count(tasks, "Yours: "+r.kind[:20]) != 1 {
					t.Fatalf("nobody read for %s: %s", r.name, tasks)
				}
			}
			second, _ := json.Marshal(f.bodies[3]["messages"])
			if s := string(second); !strings.Contains(s, "anyone can delete files") || !strings.Contains(s, "attacker: a stranger") || !strings.Contains(s, "what makes it false") {
				t.Fatalf("the check wasn't given the report: %s", s)
			}
		})
	}
}

// With -url the claims are tried on a lab copy: one is proven there, one is not, and who reads the code gets no network and no accounts.
func TestAReviewsClaimsAreTriedOnTheLabCopy(t *testing.T) {
	if !tools.JailWorks() || tools.NetJailWorks() != nil {
		t.Skip("no sandbox with network")
	}
	lab := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		who := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		switch {
		case who == "":
			w.WriteHeader(401)
		case strings.HasPrefix(r.URL.Path, "/files/") || strings.HasPrefix(r.URL.Path, "/notes/"+who):
			io.WriteString(w, map[string]string{"alice": "Alice, 12 Elm Street", "bob": "Bob, 77 Oak Lane"}[filepath.Base(r.URL.Path)])
		default:
			w.WriteHeader(403)
		}
	}))
	defer lab.Close()
	accounts := filepath.Join(t.TempDir(), "accounts.json")
	os.WriteFile(accounts, []byte(`{"alice":{"headers":{"Authorization":"Bearer alice"},"private":["12 Elm Street"]},"bob":{"headers":{"Authorization":"Bearer bob"},"private":["77 Oak Lane"]}}`), 0o600)
	claims := "a.php:7: /files/NAME and /notes/NAME don't check the owner."
	try := func(p string) string {
		return toolCall("request_as", map[string]any{"account": "all", "method": "GET", "url": lab.URL + p + "alice"})
	}
	f := &fakeLLM{replies: []string{reply(claims, ""), reply(claims, ""), reply(claims, ""), reply("CONFIRMED IN CODE: "+claims, ""),
		try("/files/"), try("/notes/"), reply("PROVEN: files. NOT REPRODUCED: notes.", ""), reply("PROVEN: files. NOT REPRODUCED: notes.", "")}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	src := t.TempDir()
	os.WriteFile(filepath.Join(src, "a.php"), []byte("<?php\n"), 0o644)
	code, b := review(t, srv.URL, src, "-url", lab.URL, "-accounts", accounts)
	var got struct {
		Report, Lab, Proven string
		Findings            []struct{ Claim string }
	}
	if err := json.Unmarshal(b, &got); err != nil || code != 0 {
		t.Fatalf("exit %d, %v: %s", code, err, b)
	}
	if len(got.Findings) != 1 || !strings.Contains(got.Findings[0].Claim, "/files/alice") || !strings.HasPrefix(got.Lab, "PROVEN: files") || !strings.HasPrefix(got.Report, "CONFIRMED") {
		t.Errorf("got %s", b)
	}
	if md, _ := os.ReadFile(got.Proven); !strings.Contains(string(md), "/files/alice") {
		t.Errorf("no report of the proof in %q: %s", got.Proven, md)
	}
	for i, b := range f.bodies {
		s, _ := json.Marshal(b)
		if lives := strings.Contains(string(s), "request_as") && strings.Contains(string(s), lab.URL); lives != (i > 3) {
			t.Errorf("request %d: lab copy and its tools: %v", i, lives)
		}
	}
	if code, b := review(t, srv.URL, src, "-accounts", accounts); code == 0 {
		t.Errorf("accounts without a lab copy: %s", b)
	}
}

// An address instead of a folder: osm collects the browser code, two readers get it without network, and the claims are tried on the app.
func TestAnAppsBrowserCodeIsReviewed(t *testing.T) {
	if !tools.JailWorks() || tools.NetJailWorks() != nil {
		t.Skip("no sandbox with network")
	}
	built := `fetch("/api/notes/"+id);` + strings.Repeat("var a=1;", 400) + "\n//# sourceMappingURL=app.js.map"
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			io.WriteString(w, `<html><script src="/app.js"></script><p>12 Elm Street`)
		case "/app.js":
			io.WriteString(w, built)
		case "/app.js.map":
			io.WriteString(w, `{"version":3,"sources":["webpack://x/./src/notes.js"],"sourcesContent":["export const auditOf = (id) => fetch('/api/audit/' + id);\n"]}`)
		case "/api/audit/alice":
			io.WriteString(w, "Alice, 12 Elm Street")
		default:
			w.WriteHeader(404)
		}
	}))
	defer app.Close()
	accounts := filepath.Join(t.TempDir(), "accounts.json")
	os.WriteFile(accounts, []byte(`{"alice":{"headers":{"Authorization":"Bearer alice"},"private":["12 Elm Street"]},"bob":{"headers":{"Authorization":"Bearer bob"},"private":["77 Oak Lane"]}}`), 0o600)
	host := "js/" + strings.ReplaceAll(strings.TrimPrefix(app.URL, "http://"), ":", "_") + "/"
	read := func(f string) string { return toolCall("read", map[string]any{"path": host + f}) }
	f := &fakeLLM{replies: []string{read("src/notes.js"), read("app.js"), read("osm-page.html"), read("osm-found.txt"), reply("notes.js:1: /api/audit/ID", ""), reply("notes.js:1: /api/audit/ID", ""), reply("UNSURE: /api/audit/ID", ""),
		toolCall("request_as", map[string]any{"account": "all", "method": "GET", "url": app.URL + "/api/audit/alice"}), reply("PROVEN: audit", ""), reply("PROVEN: audit", "")}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	code, b := review(t, srv.URL, app.URL, "-accounts", accounts)
	var got struct {
		Lab      string
		Findings []struct{ Claim string }
	}
	if err := json.Unmarshal(b, &got); err != nil || code != 0 || len(got.Findings) != 1 || !strings.Contains(got.Findings[0].Claim, "/api/audit/alice") {
		t.Fatalf("exit %d, %v: %s", code, err, b)
	}
	var all string
	for i, b := range f.bodies[:6] {
		s, _ := json.Marshal(b)
		if all += string(s); strings.Contains(string(s), `"request_as"`) {
			t.Errorf("reader's request %d has the app's tools", i)
		}
	}
	for _, w := range []string{"auditOf", "/app.js", "var a=1;", "/api/audit/{id}  GET", "12 Elm Street"} {
		if !strings.Contains(all, w) {
			t.Errorf("no reader saw %q", w)
		}
	}
	if s, _ := json.Marshal(f.bodies[7]); !strings.Contains(string(s), "The app runs at "+app.URL) || strings.Contains(string(s), "lab copy") {
		t.Errorf("%.3000s", s)
	}
	for _, args := range [][]string{{app.URL, "-url", app.URL}, {app.URL + "/nothing"}, {"https://example.com/"}} {
		if code, b := review(t, srv.URL, args[0], args[1:]...); code != 2 {
			t.Errorf("%v: exit %d, %s", args, code, b)
		}
	}
}
