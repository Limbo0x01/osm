package loop

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"osm/internal/blackboard"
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

const maxListed = 15 // addresses in a list for the model

var (
	urlRE    = regexp.MustCompile(`https?://[^\s"'<>\\|;)]+`)
	statusRE = regexp.MustCompile(`^HTTP/\S+ (\d{3})`)
	idRE     = regexp.MustCompile(`^(\d+|[0-9a-fA-F-]{16,}|.*@.*|\$?\{.*\}|<.*>|:\w+)$`)
	tokenRE  = regexp.MustCompile(`^[A-Za-z0-9_-]{10,}$`)
	// a path in a page, a script or an answer; only those with an api-like part are listed
	pathRE  = regexp.MustCompile(`(?:https?://[\w.:-]+)?/?[A-Za-z_][\w-]*(?:/(?:[\w.-]|\$?\{[\w.]+\}|<\w+>|:\w+)+)+`)
	apiRE   = regexp.MustCompile(`(^|/)(api|rest|graphql|v\d+)(/|$)`)
	assetRE = regexp.MustCompile(`(?i)\.(js|css|map|png|jpe?g|svg|gif|ico|woff2?|html?|py|txt|md)$`)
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
			if isID(q.Get(k)) && !slices.Contains([]string{"limit", "offset", "page", "size", "per_page"}, k) {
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
		case e.Tool == "request_as" && len(f) == 4:
			if a := add(f[0], f[1], f[3], status); a != nil && strings.Contains(e.Out, "\nPROVEN: ") { // checked on the side
				a.settled = true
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
// was seen getting or being refused another's. unseen: addresses in what the target sent that nobody requested.
func untested(execs []blackboard.Exec) (unsure, unseen []string) {
	all := addresses(execs)
	var paths []string // of every request, without host and query
	hosts := map[string]bool{}
	for _, a := range all {
		_, raw, _ := strings.Cut(a.shape, " ")
		_, raw, _ = strings.Cut(raw, "://")
		host, path, _ := strings.Cut(raw, "/")
		path, _, _ = strings.Cut(path, "?")
		hosts[host], paths = true, append(paths, "/"+path)
		if a.ok && !a.settled && len(a.ids) > 0 && strings.HasPrefix(a.shape, "GET ") && len(unsure) < maxListed {
			unsure = append(unsure, a.shape+"  (tried id "+strings.Join(a.ids[:min(len(a.ids), 5)], ", ")+")")
		}
	}
	for _, e := range execs {
		if !e.Ran || e.Tool == "load" || e.Tool == "prove_access" {
			continue
		}
		for _, p := range pathRE.FindAllString(e.Out, -1) {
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
			if !apiRE.MatchString(p) || strings.Count(p, "/") < 2 || assetRE.MatchString(p) || actionRE.MatchString(p) ||
				slices.Contains(unseen, p) || slices.ContainsFunc(paths, known) {
				continue
			}
			unseen = append(unseen, p)
		}
	}
	// output cut in the middle of a path leaves its start: "/api/v2/use" beside "/api/v2/user"
	whole := append(slices.Clone(unseen), paths...)
	unseen = slices.DeleteFunc(unseen, func(p string) bool {
		return slices.ContainsFunc(whole, func(q string) bool {
			i := strings.Index(q, p)
			return i >= 0 && len(q) > i+len(p) && q[i+len(p)] != '/'
		})
	})
	return unsure, unseen[:min(len(unseen), maxListed)]
}

// reminder is what a hunt is told once, when it wants to end; "" when nothing is open.
func reminder(execs []blackboard.Exec) string {
	unsure, unseen := untested(execs)
	if len(unsure)+len(unseen) == 0 {
		return ""
	}
	s := "[osm] Before you finish, this is still open in the log of your requests."
	if len(unsure) > 0 {
		s += "\n\nThese gave an object, but no account was seen getting another account's, or being refused it:\n- " + strings.Join(unsure, "\n- ") +
			"\nOther people's objects prove nothing. Request the objects of the test accounts: their ids are in answers you have, or are the newest ones (go up until it stops answering, then try the last ones)."
	}
	if len(unseen) > 0 {
		s += "\n\nThese are in the target's pages, scripts or answers, but were never requested:\n- " + strings.Join(unseen, "\n- ")
	}
	return s + "\n\nTest with GET what the user's task covers and skip the rest, then give your full final answer. You are told this once."
}
