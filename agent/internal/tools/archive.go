package tools

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os/exec"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"

	"osm/internal/recon"
)

const (
	archiveMost = 10000 // addresses asked of each archive
	archiveJS   = 10    // old scripts read
	archiveSay  = 60    // addresses told; the file has all
)

var (
	valueRE   = regexp.MustCompile(`^(\d+|[0-9a-fA-F]{8}-[0-9a-fA-F-]{27}|[0-9a-fA-F]{16,}|.*(@|%40).*)$`)
	publicRE  = regexp.MustCompile(`(?i)/\.well-known/|/i18n/|/locales?/|/feeds?/|/(?:atom|feed|rss|index|sitemap[\w-]*|browserconfig)\.xml$|/(?:manifest|search_index)\.json$`) // files every site shows
	leftRE    = regexp.MustCompile(`(?i)\.(sql|bak|old|orig|save|swp|zip|tar|t?gz|7z|rar|env|log|conf|config|ini|ya?ml|json|xml|db|sqlite|pem|key|csv|xlsx?|map|jar|war)$`)
	oldJSRE   = regexp.MustCompile(`(?i)\.m?js$`)
	buildRE   = regexp.MustCompile(`[.-][0-9a-zA-Z_]*\d[0-9a-zA-Z_]*(?:\.|$)`) // the hash in main.4f1c.js
	commonLib = regexp.MustCompile(`(?i)jquery|bootstrap|modernizr|polyfill|analytics|gtm|recaptcha|wp-includes`)
)

// archived is an address that a web archive saw, and when: the Wayback Machine's 14 digits, or "".
type archived struct{ url, at string }

func (t *Tools) wayback(ctx context.Context, q, match string) (all []archived, err error) {
	var rows [][]string
	err = t.askJSON(ctx, &rows, "GET", fmt.Sprintf("https://web.archive.org/cdx/search/cdx?url=%s&matchType=%s&output=json&fl=original,timestamp&collapse=urlkey&limit=%d&filter=%s",
		q, match, archiveMost, url.QueryEscape("!mimetype:(image|font|video|audio)/.*")), "")
	for _, r := range rows[min(len(rows), 1):] { // the first names the columns
		if len(r) == 2 {
			all = append(all, archived{r[0], r[1]})
		}
	}
	return all, err
}

func (t *Tools) commonCrawl(ctx context.Context, q, match string) (all []archived, err error) {
	var crawls []struct {
		API string `json:"cdx-api"`
	}
	if err = t.askJSON(ctx, &crawls, "GET", "https://index.commoncrawl.org/collinfo.json", ""); err != nil {
		return nil, err
	}
	if len(crawls) == 0 || !strings.HasPrefix(crawls[0].API, "https://index.commoncrawl.org/") {
		return nil, errors.New("no list of crawls")
	}
	b, code, err := t.ask(ctx, "GET", fmt.Sprintf("%s?url=%s&matchType=%s&output=json&fl=url&limit=%d", crawls[0].API, q, match, archiveMost), "") // shortcut: the newest crawl only
	if err != nil || code == 404 {                                                                                                                 // 404: it saw nothing
		return nil, err
	}
	if code != 200 {
		return nil, fmt.Errorf("HTTP %d", code)
	}
	for _, l := range strings.Split(string(b), "\n") {
		var x struct{ URL string }
		if json.Unmarshal([]byte(l), &x) == nil && x.URL != "" {
			all = append(all, archived{url: x.URL})
		}
	}
	return all, nil
}

// srcArchive: what web archives saw on a site, also what nothing links to any more, and what its old scripts ask for.
// Values stay out of the answer: an archived address can hold somebody's login or email.
func (t *Tools) srcArchive(ctx context.Context, m *recon.Map, q string) answer {
	match := "host"
	if recon.Apex(q) == q {
		match = "domain"
	}
	var wg sync.WaitGroup
	got, errs := [2][]archived{}, [2]error{}
	for i, f := range []func(context.Context, string, string) ([]archived, error){t.wayback, t.commonCrawl} {
		wg.Add(1)
		go func() { defer wg.Done(); got[i], errs[i] = f(ctx, q, match) }()
	}
	wg.Wait()
	names, note := []string{"the Wayback Machine", "Common Crawl"}, ""
	for i, err := range errs {
		if err != nil && errs[1-i] != nil {
			return failed(names[0]+" ("+cut(errs[0].Error(), 60)+") and "+names[1], errs[1])
		}
		if err != nil {
			note = "\n(" + names[i] + " did not answer (" + cut(err.Error(), 60) + "), so there may be more)"
		}
	}
	a := answer{status: "ok"}
	hosts, params, scripts := map[string]bool{}, map[string]map[string]bool{}, map[string]archived{}
	for _, x := range append(got[0], got[1]...) {
		u, err := url.Parse(x.url)
		if err != nil {
			continue
		}
		h, _ := recon.Normal(u.Hostname())
		if h != q && (match == "host" || !strings.HasSuffix(h, "."+q)) {
			continue
		}
		hosts[h] = true
		if oldJSRE.MatchString(u.Path) {
			k := h + buildRE.ReplaceAllString(u.Path, ".")
			if (h == q || h == "www."+q) && x.at > scripts[k].at && !commonLib.MatchString(u.Path) {
				scripts[k] = x
			}
			continue
		}
		if assetRE.MatchString(u.Path) && !leftRE.MatchString(u.Path) && !strings.HasSuffix(strings.ToLower(u.Path), "html") {
			continue
		}
		parts := strings.Split(u.EscapedPath(), "/")
		for i, p := range parts {
			if valueRE.MatchString(p) || len(p) > 20 && strings.ContainsAny(p, "0123456789") {
				parts[i] = "{id}"
			}
		}
		if publicRE.MatchString(u.Path) {
			continue
		}
		k := h + strings.Join(parts, "/")
		if params[k] == nil {
			params[k] = map[string]bool{}
		}
		for n := range u.Query() {
			if len(n) < 40 && !valueRE.MatchString(n) {
				params[k][n] = true
			}
		}
	}
	if len(hosts) == 0 {
		return answer{status: "empty", text: "No web archive has an address of " + q + note}
	}
	for _, h := range sortedNames(hosts) {
		if h != q {
			a.name(m, q, "web archives saw", h, "")
		}
	}
	var files, lines []string
	for _, k := range sortedNames(params) {
		l := k
		if len(params[k]) > 0 {
			l += "?" + strings.Join(sortedNames(params[k]), "&")
		}
		if leftRE.MatchString(k) {
			files = append(files, l)
		} else {
			lines = append(lines, l)
		}
	}
	weight := func(l string) int { // a name that matters, then one that takes something
		_, p, _ := strings.Cut(l, "/")
		n := 0
		if recon.Weighty.MatchString(p) {
			n = 2
		}
		if strings.Contains(p, "?") || strings.Contains(p, "{id}") {
			n++
		}
		return n
	}
	sort.SliceStable(lines, func(i, j int) bool { return weight(lines[i]) > weight(lines[j]) })
	old := t.oldScripts(ctx, scripts)
	found := readAll(old)
	all := "Addresses:\n" + strings.Join(lines, "\n") + "\n\nFiles:\n" + strings.Join(files, "\n") + "\n" + jsText(found, "")
	dir := t.keepJS(ctx, "archive-"+q, append(slices.Clip(old), script{name: "osm-found.txt", code: all}))
	rest := cmp.Or(dir, "the archives") + "/osm-found.txt"
	say := func(title string, l []string, most int) {
		if len(l) == 0 {
			return
		}
		a.text += "\n" + title + ":\n" + strings.Join(l[:min(len(l), most)], "\n")
		if len(l) > most {
			a.text += fmt.Sprintf("\n… %d more in %s", len(l)-most, rest)
		}
	}
	a.text = fmt.Sprintf("Web archives saw %d different addresses on %d hosts of %s. Many are old: only a request tells what still answers.", len(lines)+len(files), len(hosts), q)
	say("Files somebody may have left there", files, archiveSay/2)
	say("Addresses, those that sound like accounts, money or files first", lines, archiveSay)
	if len(old) > 0 {
		a.text += fmt.Sprintf("\nOut of %d old scripts, as they were then:%s", len(old), jsText(found, rest))
	}
	if dir != "" {
		a.text += "\nThe old scripts and the whole list are in " + dir + "."
	}
	a.text += note
	return a
}

// oldScripts gets the newest archived copy of the site's own scripts.
func (t *Tools) oldScripts(ctx context.Context, scripts map[string]archived) (files []script) {
	l := sortedNames(scripts)
	sort.SliceStable(l, func(i, j int) bool { return scripts[l[i]].at > scripts[l[j]].at })
	l = l[:min(len(l), archiveJS)]
	got := make([]script, len(l))
	var wg sync.WaitGroup
	for i, k := range l {
		wg.Add(1)
		go func() {
			defer wg.Done()
			x := scripts[k]
			b, code, err := t.ask(ctx, "GET", "https://web.archive.org/web/"+x.at+"id_/"+x.url, "")
			if u, bad := url.Parse(x.url); err == nil && bad == nil && code == 200 && !strings.HasPrefix(strings.TrimSpace(string(b[:min(len(b), 200)])), "<") {
				got[i] = script{name: x.at[:min(len(x.at), 8)] + path.Clean("/"+u.Path), code: string(b)}
			}
		}()
	}
	wg.Wait()
	return slices.DeleteFunc(got, func(s script) bool { return s.code == "" })
}

// srcParams runs ParamSpider outside the sandbox, like the subdomain tools: it asks the Wayback Machine, so no
// archive host has to enter the scope. The URLs it prints go to ~/recon-params.txt for dalfox and friends.
func (t *Tools) srcParams(ctx context.Context, m *recon.Map, q string) answer {
	if _, err := exec.LookPath("paramspider"); err != nil {
		return answer{status: "failed", text: "paramspider is not installed: the user can install it with /install-tools paramspider. archive covers part of this"}
	}
	cmd := exec.CommandContext(ctx, "paramspider", "-d", q, "-s")
	var out Capped
	cmd.Stdout = &out // its banner and errors stay here: they may hold paths of the user's
	err := cmd.Run()
	seen, hosts := map[string]bool{}, map[string]bool{}
	var urls []string
	for _, l := range strings.Split(out.String(), "\n") {
		l = strings.TrimSpace(l)
		u, bad := url.Parse(l)
		if bad != nil || (u.Scheme != "http" && u.Scheme != "https") || u.RawQuery == "" {
			continue
		}
		h, _ := recon.Normal(u.Hostname())
		if h != q && !strings.HasSuffix(h, "."+q) {
			continue // only the domain asked about, whatever the archive also holds
		}
		names := []string{}
		for k := range u.Query() {
			names = append(names, k)
		}
		sort.Strings(names)
		key := h + u.Path + "?" + strings.Join(names, "&") // one address per shape: values differ, the test is the same
		if !seen[key] {
			seen[key], hosts[h] = true, true
			urls = append(urls, l)
		}
	}
	if len(urls) == 0 {
		if err != nil {
			return answer{status: "failed", text: "paramspider did not run through for " + q + ". archive covers part of this"}
		}
		return answer{status: "empty", text: "ParamSpider found no address with parameters on " + q}
	}
	sort.Strings(urls)
	// Archived addresses point at hosts that may be long dead. When probing already found the live ones,
	// keep only theirs, so dalfox does not spend its time on hosts that answer nothing.
	dropped := 0
	if live := m.Lists()["urls"]; len(live) > 0 {
		alive := map[string]bool{}
		for _, u := range live {
			if parsed, bad := url.Parse(u); bad == nil {
				alive[parsed.Hostname()] = true
			}
		}
		kept := urls[:0]
		for _, u := range urls {
			parsed, _ := url.Parse(u)
			if alive[parsed.Hostname()] {
				kept = append(kept, u)
			} else {
				dropped++
			}
		}
		urls = kept
		hosts = map[string]bool{}
		for _, u := range urls {
			parsed, _ := url.Parse(u)
			hosts[parsed.Hostname()] = true
		}
		if len(urls) == 0 {
			return answer{status: "empty", text: fmt.Sprintf("ParamSpider found %d addresses with parameters on %s, none on a host that answered probing. Probe more hosts first, or they are all dead", dropped, q)}
		}
	}
	a := answer{status: "ok"}
	for _, h := range sortedNames(hosts) {
		if h != q {
			a.name(m, q, "paramspider saw", h, "")
		}
	}
	placed := ""
	if t.Box.Home != "" && t.Box.place("recon-params.txt", strings.Join(urls, "\n")+"\n") == nil {
		placed = " They are in ~/recon-params.txt, a line each, for dalfox file ~/recon-params.txt."
	}
	if dropped > 0 {
		placed += fmt.Sprintf(" %d more were on hosts that did not answer probing and were dropped.", dropped)
	}
	a.text = fmt.Sprintf("ParamSpider found %d addresses with parameters on %d hosts of %s.%s\n%s",
		len(urls), len(hosts), q, placed, strings.Join(urls[:min(len(urls), archiveSay)], "\n"))
	if len(urls) > archiveSay {
		a.text += fmt.Sprintf("\n… %d more", len(urls)-archiveSay)
	}
	return a
}
