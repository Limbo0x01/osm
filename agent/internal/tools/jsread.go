package tools

import (
	"archive/tar"
	"bytes"
	"cmp"
	"context"
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"osm/internal/js"
	"osm/internal/recon"
)

// script is a file of an app's browser code: as it was sent, or as it was written, out of a source map.
type script struct {
	name, code string
	original   bool // out of a source map
	built      bool // its originals are known: no need to read this too
}

const maxJS = 64 << 20 // bytes of code kept per page

var mapHead = regexp.MustCompile(`(?im)^(?:x-)?sourcemap:[ \t]*(\S+)`)

// originals: the files a script was built from, when its source map can be had. bad: a map that it names and that can't be read.
func (t *Tools) originals(ctx context.Context, u *url.URL, out string) (files []script, bad string) {
	head, _, _ := strings.Cut(strings.ReplaceAll(out[:min(len(out), 16<<10)], "\r\n", "\n"), "\n\n")
	at := js.MapURL(out)
	if m := mapHead.FindStringSubmatch(head); m != nil && at == "" {
		at = m[1]
	}
	if at == "" {
		return nil, ""
	}
	b := js.Inline(at)
	if b == nil {
		m, err := u.Parse(at)
		if err != nil {
			return nil, ""
		}
		if _, err := t.login(anonymous, m.String()); err != nil {
			return nil, m.String() + " (outside the scope)"
		}
		got, _ := t.fetch(ctx, Account{}, "GET", m.String(), "")
		if at = m.String(); !strings.HasPrefix(status(got), "2") {
			return nil, "" // most sites build their maps and don't publish them
		}
		b = []byte(bodyOf(got))
	} else {
		at = u.String()
	}
	src := js.Sources(b)
	if src == nil {
		return nil, fmt.Sprintf("%s (%d KB, not a whole map with the code in it)", at, len(b)>>10)
	}
	for _, n := range sortedNames(src) {
		files = append(files, script{name: n, code: src[n], original: true})
	}
	return files, ""
}

// late: where a script's further pieces are. A bundler names them from the app's root ("assets/x.js"), or beside the script.
func late(from *url.URL, code string) (us []*url.URL) {
	for _, n := range js.Late(code) {
		if first, _, ok := strings.Cut(n, "/"); ok && first != "" && !strings.HasPrefix(n, ".") && !strings.Contains(first, ":") {
			if i := strings.Index(from.Path, "/"+first+"/"); i >= 0 {
				n = from.Path[:i+1] + n
			}
		}
		if u, err := from.Parse(n); err == nil {
			us = append(us, u)
		}
	}
	return us
}

// keepJS puts the code where run_shell can search it, and says where; "" = nowhere. The jail unpacks it: its commands may
// write to that folder, so a link they left there must not lead osm's own hand elsewhere.
func (t *Tools) keepJS(ctx context.Context, host string, files []script) string {
	if t.Box.Spill == "" || len(files) == 0 {
		return ""
	}
	var b bytes.Buffer
	w, size := tar.NewWriter(&b), 0
	for _, f := range files {
		n := strings.Trim(f.name, "/")
		if size += len(f.code); size > maxJS || !filepath.IsLocal(n) {
			continue
		}
		w.WriteHeader(&tar.Header{Name: n, Mode: 0o600, Size: int64(len(f.code)), Typeflag: tar.TypeReg})
		w.Write([]byte(f.code))
	}
	w.Close()
	dir := filepath.Join(t.Box.Spill, "js", strings.ReplaceAll(host, ":", "_"))
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	box := t.Box
	box.Net = false
	cmd := box.command(ctx, "sh", "-c", `mkdir -p "$1" && tar -xf - -C "$1"`, "sh", dir)
	cmd.Stdin = &b
	if cmd.Run() != nil {
		return ""
	}
	return dir
}

var jsKinds = []struct {
	kind, title string
	most        int
}{
	{"sink", "Browser code that trusts what others choose (try prove_xss, or read the code)", 12},
	{"key", "Keys left in the code (a lead for the report: never use one)", 8},
	{"call", "Requests, with their fields", 90},
	{"graphql", "GraphQL operations", 30},
	{"role", "Roles and permissions it knows", 20},
	{"flag", "Feature flags", 20},
	{"route", "Its pages, also those nothing links to", 50},
}

// readAll reads the files, several at a time: what each kind found, each thing once.
func readAll(files []script) map[string][]js.Find {
	got := make([][]js.Find, len(files))
	slots := make(chan struct{}, atOnce)
	var wg sync.WaitGroup
	for i, f := range files {
		if f.built {
			continue
		}
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer func() { <-slots; wg.Done() }()
			got[i] = js.Read(f.name, f.code)
		}()
	}
	wg.Wait()
	all, seen := map[string][]js.Find{}, map[string]bool{}
	for _, l := range got {
		for _, x := range l {
			if k := x.Kind + x.Text; x.Kind == "sink" || !seen[k] { // the same words at another place are another sink
				seen[k] = true
				all[x.Kind] = append(all[x.Kind], x)
			}
		}
	}
	return all
}

var jsHole = regexp.MustCompile(`\$?\{[^{}/]*\}`)

// requests: one line per address with all that is sent there, those that sound like accounts, money or files first.
func requests(l []js.Find) (lines []string) {
	at := map[string]int{}
	for _, x := range l {
		how, u, _ := strings.Cut(x.Text, " ")
		u, fields, _ := strings.Cut(u, "  ")
		u, query, _ := strings.Cut(u, "?")
		if query != "" {
			how += " ?" + query
		}
		if fields != "" {
			how += " " + fields
		}
		k := jsHole.ReplaceAllString(u, "{}")
		if i, ok := at[k]; ok {
			lines[i] += " | " + how
			continue
		}
		at[k] = len(lines)
		lines = append(lines, u+"  "+how)
	}
	sort.SliceStable(lines, func(i, j int) bool {
		return recon.Weighty.MatchString(lines[i]) && !recon.Weighty.MatchString(lines[j])
	})
	return lines
}

// listed: whether an address of APIPaths is one of these requests, or the start of one.
func listed(calls []js.Find) func(string) bool {
	all := map[string]bool{}
	for _, x := range calls {
		_, u, _ := strings.Cut(x.Text, " ")
		u, _, _ = strings.Cut(u, "  ")
		u, _, _ = strings.Cut(u, "?")
		u = strings.Trim(jsHole.ReplaceAllString(u, "<id>"), "/")
		for i := range len(u) {
			if u[i] == '/' {
				all[u[:i]] = true
			}
		}
		all[u] = true
	}
	return func(p string) bool { return all[strings.Trim(jsHole.ReplaceAllString(p, "<id>"), "/")] }
}

// jsText says what stands in the code. rest: the file with all of it, or "" to say all.
func jsText(all map[string][]js.Find, rest string) string {
	var b strings.Builder
	for _, k := range jsKinds {
		var l []string
		for _, x := range all[k.kind] {
			if l = append(l, x.Text); k.kind == "sink" || k.kind == "key" {
				l[len(l)-1] = fmt.Sprintf("- %s  [%s]\n  %s", x.Text, x.At, strings.Join(strings.Fields(x.Code), " "))
			}
		}
		if k.kind == "call" {
			l = requests(all["call"])
		}
		if len(l) == 0 {
			continue
		}
		n := len(l)
		if rest != "" {
			l = l[:min(n, k.most)]
		}
		sep := "\n"
		if k.kind == "role" || k.kind == "flag" || k.kind == "route" {
			sep = "  "
		}
		if b.WriteString("\n" + k.title + ":\n" + strings.Join(l, sep)); len(l) < n {
			fmt.Fprintf(&b, "\n… %d more in %s", n-len(l), rest)
		}
	}
	return b.String()
}

// readJS: what the scripts of a page tell, for the model.
func (t *Tools) readJS(ctx context.Context, host string, files []script, all map[string][]js.Find, bad []string) string {
	n := 0
	for _, f := range files {
		if f.original {
			n++
		}
	}
	if len(all) == 0 && n == 0 && len(bad) == 0 {
		return ""
	}
	const found = "osm-found.txt" // last, so no file of the site stands in its place
	dir := t.keepJS(ctx, host, append(slices.Clip(files), script{name: found, code: jsText(all, "")}))
	text := "\n\n[osm] Read from this page's scripts (leads, nothing is proven):" + jsText(all, cmp.Or(dir, "the scripts")+"/"+found)
	if dir != "" {
		text += fmt.Sprintf("\nThe code is in %s: grep there, don't fetch it again.", dir)
	}
	if n > 0 {
		text += fmt.Sprintf("\n%d files are the original source, out of source maps that the site publishes.", n)
	}
	if len(bad) > 0 {
		text += "\nSource maps that couldn't be read: " + strings.Join(bad[:min(len(bad), 5)], ", ")
	}
	return text
}
