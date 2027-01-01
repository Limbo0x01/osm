package tools

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"osm/internal/scope"
)

// The guard stops a hunt before it harms the user's standing with a target: a locked account, a site that keeps saying
// "too many requests", or one that suddenly refuses everything. Nothing more goes to that host until the user's next
// message (Resume). Only the chat and runs with accounts have it (Extra).

const (
	refusals  = 10 // in a row before osm checks whether it was blocked
	tooManys  = 5  // 429s in a row before it stops
	badLogins = 4  // failed logins for one user name; five is a common lockout limit
	longWait  = 2 * time.Minute
	slowest   = 2 * time.Second // between requests, after a target said 429 again and again

	watchFirst = 2 * time.Second // into a command, osm asks for the first time whether the target still answers
	watchEvery = 5 * time.Second
	watchHosts = 5 // shortcut: a command's first hosts are watched; raise it when scans name more
)

type hostState struct {
	why      string // stopped, and the reason
	refused  int    // answers in a row that a block would give
	tooMany  int    // 429s in a row
	good     string // the last address that answered 2xx, and as whom
	goodAs   Account
	failed   map[string]int // user name -> failed logins
	checking bool
}

var (
	lockRE  = regexp.MustCompile(`(?i)\baccount\b[^.<>"]{0,40}\b(locked|suspended|(temporarily|been) (blocked|disabled))\b|\btoo many (failed |invalid |incorrect |unsuccessful )?(log-?in |sign-?in |password )?(attempts|tries)\b`)
	signRE  = regexp.MustCompile(`(?i)log-?_?in|sign-?_?in|/(token|sessions?|auth(enticate)?)/?$`)
	userRE  = regexp.MustCompile(`(?i)(?:^|[&"'{,\s])(?:user(?:_?name)?|e-?mail|login)["']?\s*[=:]\s*["']?([^&"',}\s]+)`)
	wrongRE = regexp.MustCompile(`(?i)\b(invalid|incorrect|wrong) (user ?name|user|e-?mail|log-?in|password|credentials)\b`)
	// answers in a shell command's output: curl -i prints them
	answerRE = regexp.MustCompile(`(?m)^HTTP/[\d.]+ \d{3}`)
	linkRE   = regexp.MustCompile(`https?://[^\s"'<>\\|;)]+`)
)

// hostKey: scheme-free host and port, without the default one; "" for no URL.
func hostKey(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	h := strings.ToLower(u.Host)
	if u.Scheme == "http" {
		return strings.TrimSuffix(h, ":80")
	}
	return strings.TrimSuffix(h, ":443")
}

// names: text holds an address on host, not on a longer name or another port.
func names(text, host string) bool {
	text = strings.ToLower(text)
	for from := 0; ; {
		i := strings.Index(text[from:], host)
		if i < 0 {
			return false
		}
		i += from
		rest := text[i+len(host):]
		rest = strings.TrimPrefix(strings.TrimPrefix(rest, ":443"), ":80")
		if (i == 0 || !strings.ContainsRune("abcdefghijklmnopqrstuvwxyz0123456789.-_", rune(text[i-1]))) &&
			(rest == "" || !strings.ContainsRune("abcdefghijklmnopqrstuvwxyz0123456789.-_:", rune(rest[0]))) {
			return true
		}
		from = i + len(host)
	}
}

// host returns a host's state; guardMu is held.
func (t *Tools) host(key string) *hostState {
	if t.hostsSeen == nil {
		t.hostsSeen = map[string]*hostState{}
	}
	if t.hostsSeen[key] == nil {
		t.hostsSeen[key] = &hostState{failed: map[string]int{}}
	}
	return t.hostsSeen[key]
}

// Stopped: the hosts nothing is sent to any more, each with the reason.
func (t *Tools) Stopped() (out []string) {
	s := t.shared()
	s.guardMu.Lock()
	defer s.guardMu.Unlock()
	s.stopDone()
	for h, st := range s.hostsSeen {
		if st.why != "" {
			out = append(out, h+" "+st.why)
		}
	}
	slices.Sort(out)
	return out
}

// Resume forgets every stop: the user read it and wrote again.
func (t *Tools) Resume() {
	s := t.shared()
	s.guardMu.Lock()
	defer s.guardMu.Unlock()
	s.hostsSeen = nil
}

// stopDone marks the applications whose bug is found; guardMu is held. Those outside the scope can't be reached anyway,
// and must not take the network from a hunt on another target.
func (t *Tools) stopDone() {
	if t.Extra == nil || !t.Extra.OneBug {
		return
	}
	for host, bug := range t.Extra.Done {
		if t.Scope.CheckURL("https://"+host) == nil {
			t.host(host).why = "has a bug already, and its program wants testing to stop there (" + bug + ")"
		}
	}
}

// foundBug: with OneBug, a proven bug ends all testing of that application.
func (t *Tools) foundBug(rawURL, bug string) {
	key := hostKey(rawURL)
	if t.Extra == nil || !t.Extra.OneBug || key == "" {
		return
	}
	s := t.shared()
	s.guardMu.Lock()
	if t.Extra.Done == nil {
		t.Extra.Done = map[string]string{}
	}
	t.Extra.Done[key] = bug
	s.guardMu.Unlock()
	t.stopHost(key, "has a bug already, and its program wants testing to stop there ("+bug+")")
	if t.Extra.OnDone != nil {
		t.Extra.OnDone(key, bug)
	}
}

func (t *Tools) stopped(rawURL string) bool {
	s := t.shared()
	s.guardMu.Lock()
	defer s.guardMu.Unlock()
	s.stopDone()
	h := s.hostsSeen[hostKey(rawURL)]
	return h != nil && h.why != ""
}

// stopHost ends everything on its way to a host. The background jobs that name it end too.
func (t *Tools) stopHost(key, why string) {
	s := t.shared()
	s.guardMu.Lock()
	h := s.host(key)
	first := h.why == ""
	if first {
		h.why = why
	}
	s.guardMu.Unlock()
	if !first {
		return
	}
	for _, j := range s.Jobs() {
		if j.Running && names(j.Command, key) {
			go s.StopJob(j.ID) // it waits for the job, whose own watch may be what called this
		}
	}
}

// observe reads one answer for signs that the target wants osm to stop.
func (t *Tools) observe(ctx context.Context, a Account, method, rawURL, body, out string) {
	key := hostKey(rawURL)
	if t.Extra == nil || key == "" || ctx.Err() != nil {
		return
	}
	st, s := status(out), t.shared()
	text := bodyOf(out)
	if st == "423" || strings.HasPrefix(st, "4") && len(text) < 5000 && lockRE.MatchString(text) {
		who := ""
		if a.name != "" {
			who = " (request as " + a.name + ")"
		}
		t.stopHost(key, "says that an account is locked"+who+": HTTP "+st)
		return
	}
	s.guardMu.Lock()
	h := s.host(key)
	if st == "429" {
		h.tooMany++
	} else {
		h.tooMany = 0
	}
	tooMany := h.tooMany
	if method == "POST" && signRE.MatchString(strings.SplitN(rawURL, "?", 2)[0]) {
		if m := userRE.FindStringSubmatch(body); m != nil {
			if slices.Contains([]string{"400", "401", "403", "422"}, st) || strings.HasPrefix(st, "2") && wrongRE.MatchString(text) {
				h.failed[m[1]]++
			} else {
				delete(h.failed, m[1])
			}
		}
	}
	check := false
	switch {
	case strings.HasPrefix(st, "2"):
		h.refused = 0
		if method == "GET" && !drasticRE.MatchString(rawURL) { // it gets asked for again
			h.good, h.goodAs = rawURL, a
		}
	case blockLike(key, st):
		if h.refused++; h.refused >= refusals && !h.checking {
			h.refused, h.checking, check = 0, true, true
		}
	default:
		h.refused = 0
	}
	good, as := h.good, h.goodAs
	s.guardMu.Unlock()
	if tooMany >= tooManys {
		t.stopHost(key, fmt.Sprintf("answered %d requests in a row with \"too many requests\" (429), although osm slowed down", tooMany))
		return
	}
	if check {
		t.stillThere(ctx, key, good, as, rawURL)
		s.guardMu.Lock()
		h.checking = false
		s.guardMu.Unlock()
	}
}

// blockLike: what a firewall or a dead server gives. 401 and 404 are everyday answers. When this machine itself gives no
// answer, no server runs there (any more), often one that a script had started: nobody shut osm out.
func blockLike(key, st string) bool {
	if u, err := url.Parse("http://" + key); st == "" && err == nil {
		if sc, err := scope.Parse(u.Hostname()); err == nil && Here(sc) {
			return false
		}
	}
	return slices.Contains([]string{"", "403", "406", "429", "503"}, st)
}

// stillThere asks again for an address that worked. An access hunt gets many honest 403s: only when that one is refused
// too has the target shut osm out.
func (t *Tools) stillThere(ctx context.Context, key, good string, as Account, any string) {
	should := ", which worked before"
	if good == "" { // nothing worked so far: its start page
		should = ", its start page"
		u, err := url.Parse(any)
		if err != nil {
			return
		}
		good, as = u.Scheme+"://"+u.Host+"/", Account{}
	}
	as, _ = t.current(as)
	out, _ := t.request(ctx, as, "GET", good, "")
	st := status(out)
	if ctx.Err() != nil || !blockLike(key, st) {
		return
	}
	t.blocked(key, good+should, st)
}

func (t *Tools) blocked(key, what, st string) {
	got := "HTTP " + st
	if st == "" {
		got = "no answer"
	}
	t.stopHost(key, fmt.Sprintf("refuses everything, also %s (%s): it may have blocked this address", what, got))
}

// watch asks a command's targets, while it runs, for an address that worked: osm can't see what a script or a scan
// sends. When they refuse it, the context ends, and the command with it. The caller calls end when the command is over;
// it says why the watch ended it, or "".
func (t *Tools) watch(ctx context.Context, command string) (_ context.Context, end func() string) {
	if t.Extra == nil || !t.Box.Net || readOnlyShell(command) {
		return ctx, func() string { return "" }
	}
	start := map[string]string{} // host -> its start page
	for _, l := range linkRE.FindAllString(command, -1) {
		if u, err := url.Parse(l); err == nil && t.Scope.CheckURL(l) == nil && len(start) < watchHosts {
			start[hostKey(l)] = u.Scheme + "://" + u.Host + "/"
		}
	}
	s := t.shared()
	s.guardMu.Lock()
	for key, h := range s.hostsSeen {
		if u, err := url.Parse(h.good); h.good != "" && err == nil && names(command, key) && len(start) < watchHosts {
			start[key] = u.Scheme + "://" + u.Host + "/"
		}
	}
	s.guardMu.Unlock()
	ctx, cancel := context.WithCancel(ctx)
	why, done := "", make(chan struct{})
	go func() {
		defer close(done)
		answered := map[string]bool{} // the start page did, so a refusal means something
		for wait := watchFirst; pause(ctx, wait); wait = watchEvery {
			for key, page := range start {
				if why = t.shutOut(ctx, key, page, answered); why != "" {
					cancel()
					return
				}
			}
		}
	}()
	return ctx, func() string { cancel(); <-done; return why }
}

func pause(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

// shutOut: why a command against this host must end now, or "". One refusal proves nothing (a hiccup, a login that ran
// out): the address is asked twice, and then the start page without a login.
func (t *Tools) shutOut(ctx context.Context, key, page string, answered map[string]bool) string {
	s := t.shared()
	s.guardMu.Lock()
	h := s.host(key)
	good, as := h.good, h.goodAs
	s.guardMu.Unlock()
	known := good != "" || answered[key]
	if good == "" {
		good = page
	}
	st := ""
	ask := func(a Account, u string) bool { // true: refused
		a, _ = t.current(a)
		out, _ := t.request(ctx, a, "GET", u, "")
		// what never let osm in may be meant for others: a port that only the target reaches, a start page that everybody is refused
		if st = status(out); known || st == "429" || st != "" && !blockLike(key, st) {
			t.observe(ctx, a, "GET", u, "", out)
		}
		return ctx.Err() == nil && blockLike(key, st)
	}
	refused := ask(as, good)
	if good == page && !refused && ctx.Err() == nil {
		answered[key] = true
	}
	refused = refused && known && pause(ctx, watchFirst) && ask(as, good) && (good == page || ask(Account{}, page))
	switch {
	case ctx.Err() != nil:
		return ""
	case t.stopped(page): // the answer said that the account is locked, or it was one 429 too many
	case !refused:
		return ""
	case st == "429":
		t.tooFast("HTTP/1.1 429\n\n")
		return key + " says \"too many requests\" (429). osm goes slower from now on: send fewer requests, and go on where it ended"
	default:
		t.blocked(key, good+", which worked before", st)
	}
	return key + " shut osm out"
}

// tooManyLogins: another try with this user name could lock the account.
func (t *Tools) tooManyLogins(method, rawURL, body string) string {
	m := userRE.FindStringSubmatch(body)
	if t.Extra.Lab || !strings.EqualFold(method, "POST") || m == nil || !signRE.MatchString(strings.SplitN(rawURL, "?", 2)[0]) {
		return ""
	}
	s := t.shared()
	s.guardMu.Lock()
	defer s.guardMu.Unlock()
	if h := s.hostsSeen[hostKey(rawURL)]; h != nil && h.failed[m[1]] >= badLogins {
		return fmt.Sprintf("%d logins as %s failed, and one more could lock that account. Go on with something else; the user can say to go on with it", badLogins, m[1])
	}
	return ""
}

// scriptLogin: where and as whom a command logs in, by its text; "" when it doesn't.
// shortcut: one address and one user name per command; Guesses asks before those that try several.
func scriptLogin(command string) (signin, user string) {
	m := userRE.FindStringSubmatch(command)
	if m == nil || !clientRE.MatchString(command) || !passRE.MatchString(command) {
		return "", ""
	}
	for _, l := range linkRE.FindAllString(command, -1) {
		if signRE.MatchString(strings.SplitN(l, "?", 2)[0]) {
			return l, m[1]
		}
	}
	return "", ""
}

var (
	refusedRE = regexp.MustCompile(`\b40[13]\b`) // a status printed by curl -i, -w or a script
	welcomeRE = regexp.MustCompile(`(?i)\b(?:20[0-4]|30[23])\b|token`)
)

// countLogins adds what a command's output shows of failed logins to those osm sent itself.
func (t *Tools) countLogins(signin, user, out string) {
	n := max(len(refusedRE.FindAllString(out, -1)), len(wrongRE.FindAllString(out, -1)))
	s := t.shared()
	s.guardMu.Lock()
	defer s.guardMu.Unlock()
	if h := s.host(hostKey(signin)); n > 0 {
		h.failed[user] += n
	} else if welcomeRE.MatchString(out) {
		delete(h.failed, user)
	}
}

const stopRule = ". osm sends nothing more there until the user answers. Don't look for a way around it: finish now, say that the hunt was stopped and why, and what is left"

// Call runs one tool call behind the guard; args is the JSON object string from the model.
func (t *Tools) Call(ctx context.Context, name, args string) (r Result) {
	if t.Extra == nil {
		return t.call(ctx, name, args)
	}
	if t.Extra.OnCall != nil {
		done := t.Extra.OnCall(name, args)
		defer func() { done(r) }()
	}
	var a struct{ Method, URL, Body, Command, Text string }
	json.Unmarshal([]byte(args), &a)
	if name == "request_as" && len(strings.Fields(a.URL)) > 1 || name == "prove_callback" && len(variants(a.URL)) > 1 { // before the checks below, which look for whole addresses
		a.URL = wholeList(a.URL)
		var all map[string]any
		json.Unmarshal([]byte(args), &all)
		all["url"] = a.URL
		b, _ := json.Marshal(all)
		args = string(b)
	}
	sends := slices.Contains([]string{"http_request", "request_as", "prove_access", "prove_change", "prove_xss", "guess_xss_params", "prove_callback", "prove_injection", "xss_spots", "nuclei", "crawl"}, name) || strings.HasPrefix(name, "mcp__")
	as := name
	if name == "job_send" { // a line typed into a shell is a command
		as, a.Command = "job_start", a.Text
	}
	shell := as == "run_shell" || as == "job_start"
	before := t.Stopped()
	if sends {
		for _, s := range before {
			if h, _, _ := strings.Cut(s, " "); names(args, h) {
				return Result{Input: cmp.Or(a.URL, args), Out: "(not run: " + s + stopRule + ")"}
			}
		}
		if why := t.tooManyLogins(a.Method, a.URL, a.Body); why != "" {
			return Result{Input: cmp.Or(a.URL, args), Out: "(not run: " + why + ")"}
		}
	}
	if in := cmp.Or(a.URL, a.Command); t.Ask == nil && t.Acts(as, in) { // nobody to ask
		return Result{Input: in, Out: "(not run: by its name an address in it changes or deletes something, and there is nobody to ask. Leave that address out and name it in your report)"}
	}
	if t.Ask == nil && !t.Extra.Lab && Guesses(as, a.Command) {
		return Result{Input: a.Command, Out: "(not run: it tries logins in a row, which could lock an account, and there is nobody to ask. Log in with single http_request calls: osm counts the failed ones. Name what you left out in your report)"}
	}
	if t.Extra.NoWrites && t.ShellWrites(as, a.Command) {
		return Result{Input: a.Command, Blocked: "changes are not allowed", Out: "(not run: it sends POST, PUT, PATCH or DELETE from the shell, where osm can't check it, and nobody watches this run. Send a login or a search with http_request, or with request_as, which is logged in already. Name a change you would have tried in your report as a lead)"}
	}
	signin, user := "", ""
	if shell {
		if signin, user = scriptLogin(a.Command); signin != "" {
			if why := t.tooManyLogins("POST", signin, "user="+user); why != "" {
				return Result{Input: a.Command, Out: "(not run: " + why + ")"}
			}
		}
	}
	r = t.call(ctx, name, args)
	if r.Ran && signin != "" {
		t.countLogins(signin, user, r.Out)
	}
	t.reconSee(name, r)
	if r.Ran && shell { // what curl -i printed
		// shortcut: every answer counts for the command's first address; read curl -v's when scripts mix hosts
		if u := linkRE.FindString(a.Command); u != "" {
			at := answerRE.FindAllStringIndex(r.Out, -1)
			for i, m := range at {
				end := len(r.Out)
				if i+1 < len(at) {
					end = at[i+1][0]
				}
				t.observe(ctx, Account{}, "", u, "", r.Out[m[0]:end])
			}
		}
	}
	if r.Ran && name == "nuclei" {
		for _, u := range strings.Fields(a.URL) {
			s := t.shared()
			s.guardMu.Lock()
			h := s.host(hostKey(u))
			good, as := h.good, h.goodAs
			s.guardMu.Unlock()
			if good != "" || strings.Contains(r.Out, "NUCLEI GAVE UP") {
				t.stillThere(ctx, hostKey(u), good, as, u)
			}
		}
	}
	for _, s := range t.Stopped() {
		if !slices.Contains(before, s) {
			r.Out += "\n\n[osm] STOPPED: " + s + stopRule + "."
		} else if shell && t.Box.Net && r.Ran {
			r.Out += "\n\n[osm] This ran without network: " + s + stopRule + "."
		}
	}
	return r
}
