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
	lockRE = regexp.MustCompile(`(?i)\baccount\b[^.<>"]{0,40}\b(locked|suspended|(temporarily|been) (blocked|disabled))\b|\btoo many (failed |invalid |incorrect |unsuccessful )?(log-?in |sign-?in |password )?(attempts|tries)\b`)
	signRE = regexp.MustCompile(`(?i)log-?_?in|sign-?_?in|/(token|sessions?|auth(enticate)?)/?$`)
	userRE = regexp.MustCompile(`(?i)(?:^|[&"{,\s])(?:user(?:_?name)?|e-?mail|login)"?\s*[=:]\s*"?([^&",}\s]+)`)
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

func (t *Tools) stopped(rawURL string) bool {
	s := t.shared()
	s.guardMu.Lock()
	defer s.guardMu.Unlock()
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
			s.StopJob(j.ID)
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
			if slices.Contains([]string{"400", "401", "403", "422"}, st) {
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
		if method == "GET" {
			h.good, h.goodAs = rawURL, a
		}
	case blockLike(st):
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

// blockLike: what a firewall or a dead server gives. 401 and 404 are everyday answers.
func blockLike(st string) bool {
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
	if ctx.Err() != nil || !blockLike(st) {
		return
	}
	got := "HTTP " + st
	if st == "" {
		got = "no answer"
	}
	t.stopHost(key, fmt.Sprintf("refuses everything, also %s%s (%s): it may have blocked this address", good, should, got))
}

// tooManyLogins: another try with this user name could lock the account.
func (t *Tools) tooManyLogins(method, rawURL, body string) string {
	m := userRE.FindStringSubmatch(body)
	if !strings.EqualFold(method, "POST") || m == nil || !signRE.MatchString(strings.SplitN(rawURL, "?", 2)[0]) {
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

const stopRule = ". osm sends nothing more there until the user answers. Don't look for a way around it: finish now, say that the hunt was stopped and why, and what is left"

// Call runs one tool call behind the guard; args is the JSON object string from the model.
func (t *Tools) Call(ctx context.Context, name, args string) Result {
	if t.Extra == nil {
		return t.call(ctx, name, args)
	}
	var a struct{ Method, URL, Body, Command string }
	json.Unmarshal([]byte(args), &a)
	sends := slices.Contains([]string{"http_request", "request_as", "prove_access", "prove_change", "prove_xss", "prove_callback", "nuclei"}, name) || strings.HasPrefix(name, "mcp__")
	shell := name == "run_shell" || name == "job_start"
	before := t.Stopped()
	if sends {
		for _, s := range before {
			if h, _, _ := strings.Cut(s, " "); names(args, h) {
				return Result{Input: cmp.Or(a.URL, args), Out: "(not run: " + s + stopRule + ")"}
			}
		}
		if t.Ask == nil && Drastic(name, a.URL) { // nobody to ask
			return Result{Input: a.URL, Out: "(not run: by its name this address changes or deletes something, and there is nobody to ask. Leave it out and name it in your report)"}
		}
		if why := t.tooManyLogins(a.Method, a.URL, a.Body); why != "" {
			return Result{Input: cmp.Or(a.URL, args), Out: "(not run: " + why + ")"}
		}
	}
	r := t.call(ctx, name, args)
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
