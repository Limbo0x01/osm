package loop

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"osm/internal/blackboard"
	"osm/internal/tools"
)

// What the log says about the target's addresses: which were requested, with what answer, and which were only seen.
// Agents hand it over with their report, and a hunt is reminded of what it left open before it ends.

// address is one shape of URL ("GET http://h/orders/{id}") and what happened there.
type address struct {
	shape   string
	ids     []string // the ids tried, in order
	who     []string // "alice 200": each account and status once
	ok      bool     // some answer was a 2xx
	settled bool     // proven to leak, or one account was refused what another got
	last    map[string]map[string]string
}

const (
	maxListed = 15 // addresses in a list for the model
	maxShown  = 8  // and for the user
)

var (
	urlRE        = regexp.MustCompile(`https?://[^\s"'<>\\|;)]+`)
	sweepRE      = regexp.MustCompile(`(?m)^(https?://\S+)  (\S+ \d{3}(?:, \S+ \d{3})*)(?:; (.*))?$`)
	provenRE     = regexp.MustCompile(`(?m)^PROVEN: .* at GET (\S+)$`)
	incompleteRE = regexp.MustCompile(` (400|422|500)$`)
	statusRE     = regexp.MustCompile(`^HTTP/\S+ (\d{3})`)
	idRE         = regexp.MustCompile(`^(\d+|[0-9a-fA-F-]{16,}|.*@.*|\$?\{.*\}|<.*>|:\w+)$`)
	tokenRE      = regexp.MustCompile(`^[A-Za-z0-9_-]{10,}$`)
	// not for a reminder: they change things or make accounts
	actionRE = regexp.MustCompile(`(?i)log-?(in|out)|sign-?(in|up|out)|regist|password|otp|verify|validate|(^|[/_-])(add|apply|change|contact|convert|create|delete|edit|receive|remove|resend|reset|return|send|unlock|update|upload)([/_-]|$)`)
)

func isID(s string) bool {
	return idRE.MatchString(s) || tokenRE.MatchString(s) && strings.ContainsAny(s, "0123456789") && strings.IndexFunc(s, func(r rune) bool { return r >= 'A' }) >= 0
}

// shapeOf puts {id} where a path or query names an object; ids are what stood there.
func shapeOf(path, query string) (shape string, ids []string) {
	segs := strings.Split(strings.TrimRight(path, "/"), "/")
	for i, s := range segs {
		if isID(s) {
			ids, segs[i] = append(ids, s), "{id}"
		}
	}
	shape = strings.Join(segs, "/")
	if q, err := url.ParseQuery(query); err == nil && len(q) > 0 {
		var ks []string
		for k := range q {
			ks = append(ks, k)
		}
		slices.Sort(ks)
		for i, k := range ks {
			if isID(q.Get(k)) && !slices.Contains([]string{"limit", "offset", "skip", "page", "size", "per_page"}, k) {
				ids, ks[i] = append(ids, q.Get(k)), k+"={id}"
			}
		}
		shape += "?" + strings.Join(ks, "&")
	}
	return shape, ids
}

// addresses reads the requests out of the log, by shape, in the order they were first made.
func addresses(execs []blackboard.Exec) []*address {
	var all []*address
	add := func(method, raw, who, status string) *address {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return nil
		}
		shape, ids := shapeOf(u.Path, u.RawQuery)
		shape = method + " " + u.Scheme + "://" + u.Host + shape
		i := slices.IndexFunc(all, func(a *address) bool { return a.shape == shape })
		if i < 0 {
			i, all = len(all), append(all, &address{shape: shape, last: map[string]map[string]string{}})
		}
		a := all[i]
		if id := strings.Join(ids, "/"); id != "" && !slices.Contains(a.ids, id) {
			a.ids = append(a.ids, id)
		}
		if status != "" {
			if w := who + " " + status; !slices.Contains(a.who, w) {
				a.who = append(a.who, w)
			}
			a.ok = a.ok || status[0] == '2'
			if a.last[raw] == nil {
				a.last[raw] = map[string]string{}
			}
			a.last[raw][who] = status
			if method == "GET" {
				got, refused := false, false
				for _, s := range a.last[raw] {
					got, refused = got || s[0] == '2', refused || s == "401" || s == "403" || s == "404"
				}
				// a refusal without a login says nothing about another account's
				a.settled = a.settled || got && refused && !strings.HasPrefix(a.last[raw]["anonymous"], "4")
			}
		}
		return a
	}
	for _, e := range execs {
		if !e.Ran {
			continue
		}
		line, _, _ := strings.Cut(e.Input, "\n")
		status := ""
		if m := statusRE.FindStringSubmatch(e.Out); m != nil {
			status = m[1]
		}
		f := strings.Fields(line)
		switch {
		case e.Tool == "request_as" && len(f) >= 4: // more: a list of addresses
			// a range that ran past its last object found nobody's that matters
			many := sweepRE.FindAllStringSubmatch(e.Out, -1)
			for _, m := range many { // account all, or a range of ids: a line per URL
				for _, p := range strings.Split(m[2], ", ") {
					who, st, _ := strings.Cut(p, " ")
					a := add(f[0], m[1], who, st)
					if m := many[len(many)-1]; a != nil && len(f) == 4 && len(many) >= 5 && !strings.Contains(m[2], " 2") {
						a.settled = true
					}
					if a != nil && len(many) == 1 && strings.HasPrefix(m[3], tools.SameForAll) && !strings.Contains(m[3], "gets the same as") { // everyone gets their own, whatever the id
						a.settled = true
					}
				}
			}
			if len(many) == 0 && len(f) == 4 {
				add(f[0], f[1], f[3], status)
			}
			for _, m := range provenRE.FindAllStringSubmatch(e.Out, -1) { // checked on the side
				if a := add("GET", m[1], "", ""); a != nil {
					a.settled = true
				}
			}
		case e.Tool == "crawl": // a line per address the app itself asked for
			for _, m := range sweepRE.FindAllStringSubmatch(e.Out, -1) {
				who, st, _ := strings.Cut(m[2], " ")
				add("GET", m[1], who, st)
			}
		case e.Tool == "prove_access" && len(f) > 3:
			if a := add(f[0], f[1], "", ""); a != nil {
				proven := strings.HasPrefix(e.Out, "PROVEN")
				a.ok = a.ok || proven
				a.settled = a.settled || proven || strings.Contains(e.Out, "the check works here")
			}
		case e.Tool == "http_request" && len(f) > 7:
			add(f[6], f[7], "anonymous", status)
		default:
			for _, u := range urlRE.FindAllString(e.Input, -1) {
				add("GET", u, "", "")
			}
		}
	}
	return all
}

// record: what the log holds of a helper's work on a target, so nobody repeats it; "" when it made no requests.
func record(execs []blackboard.Exec) string {
	var l []string
	all := addresses(execs)
	for _, a := range all {
		s := "- " + a.shape
		if len(a.ids) > 0 {
			s += "  id " + strings.Join(a.ids[:min(len(a.ids), 5)], ", ")
		}
		if len(a.who) > 0 {
			s += "  -> " + strings.Join(a.who[:min(len(a.who), 5)], ", ")
		}
		if a.settled {
			s += "  (settled)"
		}
		l = append(l, s)
	}
	if len(l) == 0 {
		return ""
	}
	more := ""
	if n := len(l) - 2*maxListed; n > 0 {
		l, more = l[:2*maxListed], fmt.Sprintf("\n- and %d more", n)
	}
	return "Requested, from osm's log (no need to repeat these):\n" + strings.Join(l, "\n") + more
}

// untested: what a hunt with test accounts leaves open. unsure: addresses that gave an object, but where no account
// was seen getting or being refused another's. broken: ones that may lack a parameter. unseen: addresses in what the target sent that nobody requested.
// acts: such addresses that change something or make accounts by their name.
func untested(execs []blackboard.Exec) (unsure, unseen, broken, acts []string) {
	all := addresses(execs)
	var paths []string // of every request, without host and query
	hosts := map[string]bool{}
	for _, a := range all {
		_, raw, _ := strings.Cut(a.shape, " ")
		_, raw, _ = strings.Cut(raw, "://")
		host, path, _ := strings.Cut(raw, "/")
		path, _, _ = strings.Cut(path, "?")
		hosts[host], paths = true, append(paths, "/"+path)
		if !a.ok && len(a.ids) == 0 && strings.HasPrefix(a.shape, "GET ") && !strings.Contains(path, "{id}") &&
			slices.ContainsFunc(a.who, func(w string) bool { return incompleteRE.MatchString(w) }) &&
			!slices.ContainsFunc(all, func(b *address) bool { return b.ok && strings.HasPrefix(b.shape, a.shape+"?") }) {
			broken = append(broken, a.shape)
		}
		if a.ok && !a.settled && len(a.ids) > 0 && strings.HasPrefix(a.shape, "GET ") {
			unsure = append(unsure, a.shape+"  (tried id "+strings.Join(a.ids[:min(len(a.ids), 5)], ", ")+")")
		}
	}
	for _, e := range execs {
		if !e.Ran && e.Tool != "caido_search" || e.Tool == "load" || e.Tool == "prove_access" {
			continue
		}
		for _, p := range tools.APIPaths(e.Out) {
			if _, rest, ok := strings.Cut(p, "://"); ok {
				host, path, _ := strings.Cut(rest, "/")
				if !hosts[host] {
					continue
				}
				p = path
			}
			p, _ = shapeOf("/"+strings.TrimPrefix(p, "/"), "")
			known := func(q string) bool { // q: requested. Scripts often hold only its end, or its start before an id
				i := strings.LastIndex(q+"/", p+"/")
				return i >= 0 && (len(q) == i+len(p) || strings.HasPrefix(q[i+len(p):], "/{id}"))
			}
			if strings.Count(p, "/") < 2 || slices.Contains(unseen, p) || slices.Contains(acts, p) || slices.ContainsFunc(paths, known) {
				continue
			}
			if actionRE.MatchString(p) {
				acts = append(acts, p)
				continue
			}
			unseen = append(unseen, p)
		}
	}
	// output cut in the middle of a path leaves its start: "/api/v2/use" beside "/api/v2/user"
	whole := slices.Concat(unseen, acts, paths)
	start := func(p string) bool {
		return slices.ContainsFunc(whole, func(q string) bool {
			i := strings.Index(q, p)
			return i >= 0 && len(q) > i+len(p) && q[i+len(p)] != '/'
		})
	}
	return unsure, slices.DeleteFunc(unseen, start), broken, slices.DeleteFunc(acts, start)
}

// Coverage is what the user reads after a hunt: what the log says was left untested, and why. "nothing found" alone
// looks like "nothing there". "" when the calls since from were no hunt and nothing was stopped.
func (e *Engine) Coverage(from int) string {
	log := e.State.Log()
	stopped := e.Tools.Stopped()
	from = min(from, len(log))
	if len(stopped) == 0 && !e.hunted(log[from:]) && investigated(log[from:]) == 0 {
		return ""
	}
	var s strings.Builder
	for _, h := range stopped {
		s.WriteString("osm stopped sending requests: " + h + ". Look at the account and the site first; your next message lets osm send again.\n")
	}
	if investigated(log[from:]) > 0 {
		s.WriteString(e.Tools.ReconLeft())
	}
	if !e.hunted(log[from:]) || investigated(log[from:]) >= reconCalls {
		return strings.TrimSpace(s.String())
	}
	all, settled := addresses(log), 0
	for _, a := range all {
		if a.settled {
			settled++
		}
	}
	unsure, unseen, broken, acts := untested(log)
	fmt.Fprintf(&s, "Tested, from osm's log: %d addresses requested. On %d it is clear whether one account gets at another's data.\n", len(all), settled)
	list := func(title string, l []string) {
		if len(l) == 0 {
			return
		}
		more := ""
		if n := len(l) - maxShown; n > 0 {
			l, more = l[:maxShown], fmt.Sprintf("\n    and %d more", n)
		}
		s.WriteString("  " + title + ":\n    " + strings.Join(l, "\n    ") + more + "\n")
	}
	list("Not clear: no account was seen getting another's object, or being refused it", unsure)
	list("Never requested, but named in the site's pages, scripts or answers", unseen)
	list("Only gave errors (400, 422, 500), so maybe a parameter was missing", broken)
	list("Not tried, because by their name they change something", acts)
	code := unproven(log)
	list("Browser code that trusts the address, never tried with prove_xss", code)
	if len(unsure)+len(unseen)+len(broken)+len(acts)+len(code) == 0 {
		s.WriteString("  Nothing osm saw was left open. Pages it never saw are not in this.\n")
	}
	s.WriteString("  Other kinds of bugs are not counted here.")
	return s.String()
}

var baseRE = regexp.MustCompile(`^GET (https?://[^/]+(?:/[^/?{}]+)*?/(?:api|rest))/`)

// unguessed: up to 4 API roots that answered something, where the usual staff lists weren't tried.
func unguessed(execs []blackboard.Exec) (out []string) {
	for _, a := range addresses(execs) {
		m := baseRE.FindStringSubmatch(a.shape)
		if m == nil || !a.ok || len(out) == 4 {
			continue
		}
		u := m[1] + "/" + tools.Common
		if !slices.Contains(out, u) && !slices.ContainsFunc(execs, func(e blackboard.Exec) bool { return strings.Contains(e.Input, u) }) {
			out = append(out, u)
		}
	}
	return out
}

// fromAddress: how osm words browser code that trusts the address (js.sinks). A target can print such a line too, so nothing
// in it may hold a sentence.
var fromAddress = regexp.MustCompile(`(?m)^- ((?:the address parameter "([\w.\[\]-]{1,60})"|the part after # in the address) (?:is put into the page as HTML|runs as code)  \[\S{1,160}\])$`)

// unproven: such code that no prove_xss was aimed at.
func unproven(execs []blackboard.Exec) (out []string) {
	for _, e := range execs {
		for _, m := range fromAddress.FindAllStringSubmatch(e.Out, maxShown) {
			at := "#"
			if m[2] != "" {
				at = m[2] + "="
			}
			if !slices.Contains(out, m[1]) && !slices.ContainsFunc(execs, func(x blackboard.Exec) bool {
				return x.Tool == "prove_xss" && x.Ran && strings.Contains(x.Input, at)
			}) {
				out = append(out, m[1])
			}
		}
	}
	return out[:min(len(out), maxShown)]
}

// How a reminder ends. Who has answered already writes only the rest: the same report twice is a tenth of a hunt's time.
const (
	wholeAnswer = "then give your full final answer."
	restAnswer  = "then answer with only what is new or has changed, or \"nothing new\": osm keeps the answer you gave and puts this behind it."
)

// afterAnswer is a reminder for an agent that has answered, and what of that answer to keep: "" when a whole new one is wanted.
func afterAnswer(open, answer string) (say, kept string) {
	if say = strings.Replace(open, wholeAnswer, restAnswer, 1); say != open {
		kept = answer
	}
	return say, kept
}

// joined is the answer that was kept and what came after it.
func joined(kept, rest string) string {
	if kept == "" {
		return rest
	}
	if strings.EqualFold(strings.Trim(rest, " \n.*"), "nothing new") {
		return kept
	}
	return kept + "\n\n" + rest
}

// reminder is what a hunt is told once, when it wants to end; "" when nothing is open.
func reminder(execs []blackboard.Exec, guess bool) string {
	unsure, unseen, broken, _ := untested(execs)
	for _, l := range []*[]string{&unsure, &unseen, &broken} {
		*l = (*l)[:min(len(*l), maxListed)]
	}
	bases, code := unguessed(execs), unproven(execs)
	if !guess {
		bases = nil
	}
	if len(unsure)+len(unseen)+len(broken)+len(bases)+len(code) == 0 {
		return ""
	}
	s := "[osm] Before you finish, this is still open in the log of your requests."
	if len(unsure) > 0 {
		s += "\n\nThese gave an object, but no account was seen getting another account's, or being refused it:\n- " + strings.Join(unsure, "\n- ") +
			"\nOther people's objects prove nothing. Request the objects of the test accounts: their ids are in answers you have, or are the newest ones: request the address as account all with a range, such as {1-30}, and go on up until it stops answering."
	}
	if len(unseen) > 0 {
		s += "\n\nThese are in the target's pages, scripts or answers, but were never requested:\n- " + strings.Join(unseen, "\n- ")
	}
	if len(broken) > 0 {
		s += "\n\nThese failed as asked (400, 422 or 500) and may only need a query parameter, such as an id:\n- " + strings.Join(broken, "\n- ")
	}
	if len(bases) > 0 {
		s += "\n\nLists for staff are often not linked anywhere. osm tries the usual ones for you, one request_as each:\n- " + strings.Join(bases, "\n- ")
	}
	if len(code) > 0 {
		s += "\n\nThis browser code trusts the address, and no prove_xss was aimed at it. One call each settles it, and what it proves is a finding of this hunt too, unless the user's task rules it out:\n- " + strings.Join(code, "\n- ")
	}
	return s + "\n\nWith request_as and account all, many addresses in one call, test what the user's task covers and skip the rest, " + wholeAnswer + " You are told this once."
}
