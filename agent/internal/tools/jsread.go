package tools

import (
	"archive/tar"
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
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

const (
	maxJS   = 64 << 20 // bytes of code kept per page, and of one source map
	newMost = 40       // changes told
)

// bigKey: this request may fetch that many bytes.
type bigKey struct{}

// whole gets a script, or a source map, which is often 10 to 30 MB. From this machine the sandbox's network (pasta) loses the
// end of about one in ten answers over 2 MB, so it asks again.
func (t *Tools) whole(ctx context.Context, u string, most int) (out string) {
	ctx = context.WithValue(ctx, bigKey{}, most)
	for range 3 {
		var code int
		if out, code = t.fetch(ctx, Account{}, "GET", u, ""); code != 28 || ctx.Err() != nil { // curl's "timed out"
			break
		}
	}
	return out
}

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
		got := t.whole(ctx, m.String(), maxJS)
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

// keepJS puts the code where run_shell can search it, in lines one can read, and says where; "" = nowhere. The jail unpacks it: its commands may
// write to that folder, so a link they left there must not lead osm's own hand elsewhere.
func (t *Tools) keepJS(ctx context.Context, host string, files []script) string {
	if t.Box.Spill == "" || len(files) == 0 {
		return ""
	}
	var b bytes.Buffer
	var kept []script
	w, size := tar.NewWriter(&b), 0
	for _, f := range files {
		n, code := strings.Trim(f.name, "/"), js.Lines(f.code)
		if size += len(code); size > maxJS || !filepath.IsLocal(n) {
			continue
		}
		kept = append(kept, script{name: n, code: code})
		w.WriteHeader(&tar.Header{Name: n, Mode: 0o600, Size: int64(len(code)), Typeflag: tar.TypeReg})
		w.Write([]byte(code))
	}
	w.Close()
	dir := filepath.Join(t.Box.Spill, "js", strings.ReplaceAll(host, ":", "_"))
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	box := t.Box
	box.Net = false
	// true: a site may give a file and a folder one name, and the rest is still worth having
	cmd := box.command(ctx, "sh", "-c", `mkdir -p "$1" && { tar -xf - -C "$1"; true; }`, "sh", dir)
	cmd.Stdin = &b
	if cmd.Run() == nil {
		return dir
	}
	// No usable jail here (bubblewrap missing or its namespaces refused): write
	// the files directly, rooted at dir so a link left there still cannot lead
	// osm's own hand elsewhere, instead of losing the lists altogether.
	if os.MkdirAll(dir, 0o700) != nil {
		return ""
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return ""
	}
	defer root.Close()
	for _, f := range kept {
		if parent := filepath.Dir(f.name); parent != "." {
			root.MkdirAll(parent, 0o700)
		}
		out, err := root.OpenFile(f.name, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			continue // as with tar above: the rest is still worth having
		}
		out.WriteString(f.code)
		out.Close()
	}
	return dir
}

// AppCode opens an app as this account and puts the code of its pages into the work folder, js/HOST, for a review: the scripts, and the
// original files where the site publishes its source maps. What osm saw and read there itself stands beside them.
func (t *Tools) AppCode(ctx context.Context, name, rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return err
	}
	a, err := t.login(name, rawURL)
	if err != nil {
		return err
	}
	page, code := t.fetch(ctx, a, "GET", rawURL, "")
	if code != 0 || !strings.HasPrefix(status(page), "2") {
		return fmt.Errorf("%s gave no page: %.200s", rawURL, strings.TrimSpace(t.maskLogins(page)))
	}
	spill := t.Box.Spill
	t.Box.Spill = t.Box.Dir
	defer func() { t.Box.Spill = spill }()
	crawled := t.crawl(ctx, name, rawURL).Out
	t.scripts(ctx, rawURL, page) // without a browser, those that the page names
	if t.keepJS(ctx, u.Host, []script{{name: "osm-page.html", code: t.maskLogins(bodyOf(page))}, {name: "osm-crawl.txt", code: crawled}}) == "" {
		return errors.New("the code can't be written to " + t.Box.Dir)
	}
	return nil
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
	{"host", "Hosts in the code: theirs, and cloud services that may be theirs (test only what the scope allows)", 30},
	{"route", "Its pages, also those nothing links to", 50},
}

// readAll reads the files, several at a time: what each kind found, each thing once.
func readAll(files []script) map[string][]js.Find {
	got := make([][]js.Find, len(files))
	slots := make(chan struct{}, runtime.NumCPU())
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
	base := baseOf(got)
	all, seen := map[string][]js.Find{}, map[string]bool{}
	for _, l := range got {
		for _, x := range l {
			if x.Kind == "call" && base != "" {
				x.Text = strings.Replace(x.Text, " "+base+"/", " /", 1)
			}
			if k := x.Kind + x.Text; x.Kind == "sink" || !seen[k] { // the same words at another place are another sink
				seen[k] = true
				all[x.Kind] = append(all[x.Kind], x)
			}
		}
	}
	if base != "" {
		all["base"] = []js.Find{{Text: base}}
	}
	return all
}

var baseRE = regexp.MustCompile(`^[A-Z]+ (\{[^{}/]*\})/`)

// baseOf: what stands before most addresses, as in {apiUrl}/orders: the app's own server, so it says nothing.
func baseOf(got [][]js.Find) string {
	n, calls := map[string]int{}, 0
	for _, l := range got {
		for _, x := range l {
			if x.Kind == "call" {
				calls++
				if m := baseRE.FindStringSubmatch(x.Text); m != nil {
					n[m[1]]++
				}
			}
		}
	}
	for b, k := range n {
		if 2*k > calls {
			return b
		}
	}
	return ""
}

var (
	inCodeRE = regexp.MustCompile(`(?i)(?:https?:|wss?:)?//([a-z0-9][a-z0-9.-]{2,100}\.[a-z]{2,20})(/[a-z0-9._-]{3,63})?`)
	bucketRE = regexp.MustCompile(`(?i)^(?:s3[a-z0-9.-]*\.amazonaws\.com|storage\.googleapis\.com|firebasestorage\.googleapis\.com)$`) // the bucket is the path's first part
	cloudRE  = regexp.MustCompile(`(?i)\.(?:s3[a-z0-9.-]*\.amazonaws\.com|(?:execute-api|elb|cognito-idp)[a-z0-9.-]*\.amazonaws\.com|storage\.googleapis\.com|blob\.core\.windows\.net|azurewebsites\.net|firebaseio\.com|firebasedatabase\.app|cloudfunctions\.net|run\.app|appspot\.com|digitaloceanspaces\.com|r2\.dev|workers\.dev|supabase\.co|herokuapp\.com|vercel\.app|netlify\.app|ngrok\.io|ngrok-free\.app)$`)
)

// hostsIn: other hosts of the page's domain, and cloud services, that its code names.
func hostsIn(files []script, page string) (l []js.Find) {
	seen := map[string]bool{strings.ToLower(page): true}
	for _, f := range files {
		for _, m := range inCodeRE.FindAllStringSubmatch(f.code, -1) {
			h := strings.ToLower(m[1])
			if bucketRE.MatchString(h) && m[2] != "" {
				h += m[2]
			} else if !cloudRE.MatchString(h) && recon.Apex(h) != recon.Apex(page) {
				continue
			}
			if !seen[h] {
				seen[h] = true
				l = append(l, js.Find{Kind: "host", Text: h, At: f.name})
			}
		}
	}
	return l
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
		if x.For != "" {
			how += gated + x.For + ")"
		}
		k := jsHole.ReplaceAllString(u, "{}")
		if i, ok := at[k]; ok {
			lines[i] += " | " + how
			continue
		}
		at[k] = len(lines)
		lines = append(lines, u+"  "+how)
	}
	rank := func(l string) (n int) {
		if strings.Contains(l, gated) {
			n = 2
		}
		if recon.Weighty.MatchString(l) {
			n++
		}
		return n
	}
	sort.SliceStable(lines, func(i, j int) bool { return rank(lines[i]) > rank(lines[j]) })
	return lines
}

const gated = "  (offered only to: "

// gate: addresses that the app's own code offers only to a role.
type gate struct {
	path *regexp.Regexp
	role string
}

var baseHole = regexp.MustCompile(`^(?:https?://[^/]+|\$?\{[^{}/]*\})`)

// keepGates remembers them for forOthers.
func (t *Tools) keepGates(calls []js.Find) {
	for _, x := range calls {
		_, u, _ := strings.Cut(x.Text, " ")
		u, _, _ = strings.Cut(u, "  ")
		u, _, _ = strings.Cut(baseHole.ReplaceAllString(u, ""), "?")
		if x.For == "" || strings.Trim(jsHole.ReplaceAllString(u, ""), "/") == "" {
			continue
		}
		parts := jsHole.Split(u, -1)
		for i, p := range parts {
			parts[i] = regexp.QuoteMeta(p)
		}
		if re, err := regexp.Compile("^/?" + strings.TrimPrefix(strings.Join(parts, "[^/]+"), "/") + "/?$"); err == nil {
			t.gates = append(t.gates, gate{re, x.For})
		}
	}
}

// forOthers: a remark when these accounts were let in where the app's own code offers the address only to a role.
func (t *Tools) forOthers(rawURL string, in []string) string {
	u, err := url.Parse(rawURL)
	if err != nil || len(in) == 0 {
		return ""
	}
	for _, g := range t.gates {
		if g.path.MatchString(u.Path) {
			return fmt.Sprintf("STRONG LEAD: the app's own code offers this only to %q, and the server let in %s. If they lack that role, the server doesn't check it", g.role, strings.Join(in, ", "))
		}
	}
	return ""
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
		title := k.title
		if k.kind == "call" {
			if l = requests(all["call"]); len(all["base"]) > 0 {
				title += " (most have " + all["base"][0].Text + " in front, which the code sets elsewhere: usually this site)"
			}
			if len(l) > 0 && strings.Contains(l[0], gated) { // they come first
				title += " (\"offered only to\": the browser checks that role, so see whether the server does)"
			}
		}
		if len(l) == 0 {
			continue
		}
		n := len(l)
		if rest != "" {
			l = l[:min(n, k.most)]
		}
		sep := "\n"
		if k.kind == "role" || k.kind == "flag" || k.kind == "host" || k.kind == "route" {
			sep = "  "
		}
		if b.WriteString("\n" + title + ":\n" + strings.Join(l, sep)); len(l) < n {
			fmt.Fprintf(&b, "\n… %d more in %s", n-len(l), rest)
		}
	}
	return b.String()
}

// newInCode: what a page's scripts say that they didn't when osm last worked on this target: nobody has tested it yet.
func (t *Tools) newInCode(page *url.URL, all map[string][]js.Find) string {
	m := t.Extra.Recon
	if m == nil || !m.Ours(page.Hostname()) {
		return ""
	}
	var says []string
	for _, k := range jsKinds {
		for _, x := range all[k.kind] {
			says = append(says, k.kind+" "+x.Text)
		}
	}
	news, since := m.Changed(page.Host+page.Path, says)
	if len(news) == 0 {
		return ""
	}
	n := len(news)
	text := fmt.Sprintf("\nNew since %s, so nobody has tested it yet, start here:\n%s", since.Format("2006-01-02"), strings.Join(news[:min(n, newMost)], "\n"))
	if n > newMost {
		text += fmt.Sprintf("\n… %d more", n-newMost)
	}
	return text
}

// sinkURLs: ready prove_xss addresses for sink leads that name the address parameter (or the part after #) they read,
// each once, at most twelve. A lead to prove, not a finding: only prove_xss saying PROVEN counts.
func sinkURLs(page *url.URL, sinks []js.Find) []string {
	var out []string
	seen := map[string]bool{}
	for _, x := range sinks {
		if x.Try == "" || x.Param == "" && !x.Hash || len(out) == 12 {
			continue
		}
		u := *page
		// escaped around the marker, which itself stays as {{osm}} for prove_xss to replace
		try := strings.ReplaceAll(url.QueryEscape(x.Try), "%7B%7Bosm%7D%7D", "{{osm}}")
		if x.Hash {
			u.Fragment = x.Try
			u.RawFragment = strings.ReplaceAll(url.PathEscape(x.Try), "%7B%7Bosm%7D%7D", "{{osm}}")
		} else {
			q := u.Query()
			q.Set(x.Param, "\x00")
			u.RawQuery = strings.Replace(q.Encode(), "%00", try, 1)
			u.Fragment, u.RawFragment = "", ""
		}
		if s := u.String(); !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// readJS: what the scripts of a page tell, for the model.
func (t *Tools) readJS(ctx context.Context, page *url.URL, files []script, all map[string][]js.Find, bad []string) string {
	t.keepGates(all["call"])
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
	dir := t.keepJS(ctx, page.Host, append(slices.Clip(files), script{name: found, code: jsText(all, "")}))
	text := "\n\n[osm] Read from this page's scripts (leads, nothing is proven):" + t.newInCode(page, all) + jsText(all, cmp.Or(dir, "the scripts")+"/"+found)
	if t.Loaded("prove_xss") {
		if urls := sinkURLs(page, all["sink"]); len(urls) > 0 {
			text += "\nReady prove_xss addresses for the sinks above (leads to prove, not findings):\n- " + strings.Join(urls, "\n- ")
		}
	}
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
