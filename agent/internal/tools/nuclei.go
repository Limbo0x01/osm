package tools

import (
	"cmp"
	"context"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// nuclei (ProjectDiscovery) checks a target against thousands of community templates. osm runs the user's own copy in
// the jail, with the scope, the program's headers and rate, and an account's login; what it matches is a lead.

const (
	nucleiCap  = 30 * time.Minute
	nucleiRate = 50 // requests a second when the program names no limit; nuclei's own default is 150
)

var (
	nucleiTags = regexp.MustCompile(`^[A-Za-z0-9][\w.-]*(,[A-Za-z0-9][\w.-]*)*$`)
	nucleiCVE  = regexp.MustCompile(`(?i)^cve-\d{4}-\d+$`)
	nucleiHit  = regexp.MustCompile(`^\[[^\]\s]+\] \[[a-z]+\] \[(info|low|medium|high|critical|unknown)\] `)
	nucleiDone = regexp.MustCompile(`^\[[\d:]+\] .*Errors: (\d+) \| Requests: (\d+)/(\d+)`)
)

// nucleiTemplates: the user's template folder on the host, wherever nuclei was told to keep it.
func nucleiTemplates() string {
	if d := os.Getenv("NUCLEI_TEMPLATES_DIR"); d != "" {
		return d
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "nuclei-templates")
}

// nucleiBinds shows the templates, and the list of those nuclei never runs unasked, in the jail's own home.
func nucleiBinds(jailHome string) []string {
	home, _ := os.UserHomeDir()
	ignore := filepath.Join(".config", "nuclei", ".nuclei-ignore")
	// an empty folder for nuclei's settings in every command: with a config.yaml left there by an earlier one, the
	// nuclei tool sent an account's login through a proxy of the model's choice, and ran its templates
	return []string{"--ro-bind-try", nucleiTemplates(), filepath.Join(jailHome, "nuclei-templates"),
		"--tmpfs", filepath.Join(jailHome, ".config", "nuclei"),
		"--ro-bind-try", filepath.Join(home, ignore), filepath.Join(jailHome, ignore)}
}

// nucleiPick: the flags that choose the templates for what the model asked to check.
func nucleiPick(check string) ([]string, error) {
	never := []string{"dos", "intrusive", "bruteforce", "fuzz", "local"}
	guess := []string{"default-login", "creds-stuffing"} // password guesses: only when asked for by name
	switch {
	case check == "site":
		return []string{"-tags", "exposure,misconfig,config,panel,tech", "-eid", "http-missing-security-headers", "-etags", strings.Join(append(never, guess...), ",")}, nil
	case check == "inputs":
		return []string{"-dast", "-etags", strings.Join(append(never, guess...), ",")}, nil
	case !nucleiTags.MatchString(check):
		return nil, fmt.Errorf(`check %q: use site, inputs, or template tags and CVE ids with commas, e.g. wordpress,cve`, check)
	}
	var tags, ids []string
	for _, w := range strings.Split(check, ",") {
		if nucleiCVE.MatchString(w) {
			ids = append(ids, strings.ToUpper(w))
		} else {
			tags = append(tags, strings.ToLower(w))
		}
	}
	if len(tags) > 0 && len(ids) > 0 {
		return nil, fmt.Errorf("ask for CVE ids and tags in two calls: nuclei runs only what matches both")
	}
	for _, w := range tags {
		if slices.Contains(never, w) {
			return nil, fmt.Errorf("osm doesn't run nuclei's %q templates: they can harm the target", w)
		}
	}
	guess = slices.DeleteFunc(guess, func(g string) bool { return slices.Contains(tags, g) })
	out := []string{"-etags", strings.Join(append(never, guess...), ",")}
	if len(ids) > 0 {
		return append(out, "-id", strings.Join(ids, ",")), nil
	}
	return append(out, "-tags", strings.Join(tags, ",")), nil
}

func (t *Tools) nuclei(ctx context.Context, urls, check, account string) Result {
	check, account = cmp.Or(strings.TrimSpace(check), "site"), cmp.Or(account, anonymous)
	targets := strings.Fields(urls)
	in := fmt.Sprintf("nuclei %s: %s", check, strings.Join(targets, " "))
	if account != anonymous {
		in += " as " + account
	}
	pick, err := nucleiPick(check)
	if err != nil {
		return t.refuse(in, err.Error())
	}
	if len(targets) == 0 {
		return t.refuse(in, "no url")
	}
	if !t.Box.Net {
		return t.refuse(in, "no network: the user sets the target with /scope")
	}
	var hosts []string
	var a Account
	argv := []string{"nuclei", "-ni", "-duc", "-nc", "-stats", "-si", "5"} // -ni: no calls to a public callback server
	for _, u := range targets {
		if a, err = t.login(account, u); err != nil {
			return Result{Input: in, Blocked: err.Error(), Out: "(not run: " + err.Error() + ")"}
		}
		if check == "inputs" && !strings.Contains(u, "=") {
			return t.refuse(in, "inputs tests the parameters of an address, and "+u+" has none: give one such as /search?q=a")
		}
		argv = append(argv, "-u", u)
		p, _ := url.Parse(u) // login checked it
		hosts = append(hosts, net.JoinHostPort(p.Hostname(), cmp.Or(p.Port(), map[string]string{"http": "80", "https": "443"}[p.Scheme])))
	}
	if _, err := exec.LookPath("nuclei"); err != nil {
		return t.refuse(in, "nuclei is not installed. The user can install it: https://docs.projectdiscovery.io/tools/nuclei/install")
	}
	if _, err := os.Stat(nucleiTemplates()); err != nil {
		return t.refuse(in, "nuclei has no templates yet. The user gets them by typing: !nuclei -ut")
	}
	rate := nucleiRate
	if n := t.box().Rate; n > 0 {
		rate = n
	}
	argv = append(append(argv, "-rl", fmt.Sprint(rate)), pick...)
	argv = append(argv, t.programHeaders()...)
	if account != anonymous {
		a, _ = t.current(a)
		argv = append(argv, "-dr") // the login follows no redirect
		for _, k := range sortedNames(a.Headers) {
			argv = append(argv, "-H", k+": "+a.Headers[k])
		}
	}
	if r, ok := t.allowed(ctx, "nuclei", fmt.Sprintf("%s\nup to %d requests a second", in, rate)); !ok {
		return r
	}
	b, start, raw := t.box(), time.Now(), ""
	b.Timeout = nucleiCap
	b.Whole = func(out string) { raw = out }
	// loading the templates takes v3.4 a thousand threads and more; with stacks of 8 MB they run into the jail's memory limit
	ctx, end := t.watch(ctx, urls)
	out, code := b.Run(ctx, append([]string{"bash", "-c", `ulimit -s 512; exec "$@"`, "nuclei"}, argv...)...)
	took := time.Since(start)
	t.see(raw)
	report := nucleiReport(cmp.Or(raw, out), hosts, took)
	if why := end(); why != "" {
		report += "\n\n[osm] Ended early: " + why
	}
	return Result{Out: t.maskLogins(b.Limit(report, 0)), Input: in, Ran: true, Exit: code, Took: took}
}

// nucleiReport: the matches, worst first, and how much of the scan ran. Without that, a scan that failed or was cut
// short would read as a clean target.
func nucleiReport(raw string, hosts []string, took time.Duration) string {
	var hits, bad, gone, last []string
	finished := false
	for _, l := range strings.Split(raw, "\n") {
		l = strings.TrimSpace(l)
		switch {
		case nucleiHit.MatchString(l):
			if !slices.Contains(hits, l) {
				hits = append(hits, l)
			}
		case nucleiDone.MatchString(l):
			last = nucleiDone.FindStringSubmatch(l)
		case strings.Contains(l, "Scan completed"):
			finished = true
		case strings.Contains(l, "FTL") || strings.HasPrefix(l, "fatal error: ") || strings.HasPrefix(l, "(network sandbox"):
			bad = append(bad, l)
		default:
			for _, h := range hosts {
				if strings.Contains(l, "Skipped "+h+" ") && !slices.Contains(gone, h) {
					gone = append(gone, h)
				}
			}
		}
	}
	rank := []string{"critical", "high", "medium", "low", "unknown", "info"}
	slices.SortStableFunc(hits, func(x, y string) int {
		return slices.Index(rank, nucleiHit.FindStringSubmatch(x)[1]) - slices.Index(rank, nucleiHit.FindStringSubmatch(y)[1])
	})
	head := fmt.Sprintf("nuclei: %d matches in %s", len(hits), took.Round(time.Second))
	if last != nil {
		head += fmt.Sprintf(", %s requests, %s errors", last[2], last[1])
	}
	switch {
	case !finished && last != nil:
		head += fmt.Sprintf(". NOT FINISHED: it was stopped after %s of %s requests, so the rest is untested", last[2], last[3])
	case !finished || last == nil || last[2] == "0":
		head += ". THE SCAN DID NOT RUN, so this says nothing about the target"
		if len(bad) == 0 {
			bad = append(bad, raw[max(0, len(raw)-600):])
		}
	}
	if last != nil {
		if e, _ := strconv.Atoi(last[1]); e > 0 {
			if n, _ := strconv.Atoi(last[2]); 2*e >= n {
				head += ". MOST REQUESTS FAILED: is the target up? This says little about it"
			}
		}
	}
	if len(gone) > 0 {
		head += ". NUCLEI GAVE UP ON " + strings.Join(gone, ", ") + ", which stopped answering: the rest is untested there"
	}
	if len(hits) > 0 {
		head += ". These are leads, not proven bugs: check each with a request of your own"
	}
	return strings.TrimSpace(strings.Join(slices.Concat([]string{head}, hits, bad[:min(len(bad), 5)]), "\n"))
}
