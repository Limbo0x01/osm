package main

import (
	"encoding/json"
	"flag"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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
			t.Setenv("HOME", t.TempDir())
			oldArgs, oldFlags, oldOut := os.Args, flag.CommandLine, os.Stdout
			defer func() { os.Args, flag.CommandLine, os.Stdout = oldArgs, oldFlags, oldOut }()
			flag.CommandLine = flag.NewFlagSet("osm", flag.ContinueOnError)
			os.Args = []string{"osm", "-endpoint", srv.URL + "/v1", "-model", "m1", "-review", src, "-home", t.TempDir(), "-out", t.TempDir(), "-desc", "attacker: a stranger"}
			r, w, _ := os.Pipe()
			os.Stdout = w
			code := run()
			w.Close()
			b, _ := io.ReadAll(r)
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
