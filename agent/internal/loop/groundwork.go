package loop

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

	"osm/internal/blackboard"
	"osm/internal/model"
	"osm/internal/tools"
)

// The requests every hunt needs, made by osm and not by the model: 70% of a hunt's calls only asked for the next address
// on a list, and nearly all of its time is the model thinking.

const (
	groundCalls = 40   // addresses osm asks for by itself before the first step; half of that before the end
	groundChars = 9000 // what the model reads of them
	groundBody  = 200  // chars of one answer
)

var (
	ownIDRE = regexp.MustCompile(`"(?:_?id|uuid)"\s*:\s*"?([\w-]{1,40})`)
	meRE    = regexp.MustCompile(`/(me|profile|whoami)$`) // an account's own id stands there
	partRE  = regexp.MustCompile(`(?m)^--- as (\S+): (\S+)\n`)
	nameRE  = regexp.MustCompile(`[{<:](\w+)[}>]?$`)
	behind  = regexp.MustCompile(`\(` + tools.TakesID + `: ([^)\n]*)\)`)
)

// groundwork opens the start page, crawls the app as one account and asks for each read-only address it sees as every
// account. What came back goes to the model as the result of a call: it is the target's words, not the user's.
func (e *Engine) groundwork(ctx context.Context) []model.Msg {
	ctx, stop := e.Audit.Watch(ctx)
	defer stop()
	from, start := len(e.State.Log()), time.Now()
	first := request(e.Cfg.Start)
	e.byItself(ctx, first)
	names := sorted(e.Tools.Extra.Accounts)
	if _, err := tools.Browser(); err == nil && len(names) > 0 {
		e.byItself(ctx, call("crawl", map[string]string{"account": names[0], "url": e.Cfg.Start}))
	}
	n := e.askDue(ctx, groundCalls)
	if e.Tools.Extra.Guess {
		n += e.guess(ctx) + e.askDue(ctx, groundCalls/2)
	}
	e.Sup.NewAttempt() // the model has repeated nothing yet
	e.note("[agent] osm asked for %d addresses as every account in %.0fs, before the first step", n, time.Since(start).Seconds())
	tc := model.ToolCall{ID: "osm_0", Type: "function"}
	tc.Function.Name, tc.Function.Arguments = first.Name, first.Args
	return []model.Msg{{Role: "assistant", ToolCalls: []model.ToolCall{tc}},
		{Role: "tool", ToolCallID: tc.ID, Content: "[osm] osm asked for this page, crawled the app and asked for each read-only address it saw as every account.\n" + digest(e.State.Log(), from, true)}}
}

// Ground is the groundwork for an agent outside that takes the model's place (see Call); "" when the job has none, or has begun.
func (e *Engine) Ground(ctx context.Context) string {
	if e.Cfg.Start == "" || len(e.State.Execs) > 0 {
		return ""
	}
	msgs := e.groundwork(ctx)
	return msgs[len(msgs)-1].Content
}

func sorted[V any](m map[string]V) (ks []string) {
	for k := range m {
		ks = append(ks, k)
	}
	slices.Sort(ks)
	return ks
}

func call(tool string, args map[string]string) tools.Call {
	b, _ := json.Marshal(args)
	return tools.Call{Name: tool, Args: string(b)}
}

func request(u string) tools.Call {
	return call("request_as", map[string]string{"account": "all", "method": "GET", "url": u})
}

// byItself runs a call the model didn't ask for; it isn't taken off the model's calls.
func (e *Engine) byItself(ctx context.Context, c tools.Call) {
	if e.Sup.MaxCalls > 0 {
		e.Sup.MaxCalls++
	}
	e.runCall(ctx, c)
}

// where an API's description usually is, when no page names it
var specs = []string{"/openapi.json", "/swagger.json", "/v3/api-docs", "/swagger/v1/swagger.json", "/api-docs"}

// guess asks for usual addresses that nothing links to: the API's description, until one answers, and lists for staff.
func (e *Engine) guess(ctx context.Context) (n int) {
	at, err := url.Parse(e.Cfg.Start)
	if err != nil {
		return 0
	}
	for _, p := range specs {
		log := e.State.Log()
		if ctx.Err() != nil || len(e.Tools.Stopped()) > 0 || slices.ContainsFunc(log, func(x blackboard.Exec) bool { return strings.Contains(x.Out, tools.Described) }) {
			break
		}
		e.byItself(ctx, request(at.Scheme+"://"+at.Host+p))
		n++
	}
	for _, u := range unguessed(e.State.Log()) {
		if ctx.Err() == nil && len(e.Tools.Stopped()) == 0 {
			e.byItself(ctx, request(u))
			n++
		}
	}
	return n
}

// askDue asks for up to most addresses that are due, and for those their answers bring up.
func (e *Engine) askDue(ctx context.Context, most int) (n int) {
	tried := map[string]bool{} // also what a rule refused: it stays due
	for n < most {
		next := slices.DeleteFunc(due(e.State.Log(), e.Cfg.Start, e.Tools.Extra.Accounts), func(u string) bool { return tried[u] })
		if len(next) == 0 {
			return n
		}
		for _, u := range next[:min(len(next), most-n)] {
			if ctx.Err() != nil || len(e.Tools.Stopped()) > 0 {
				return n
			}
			tried[u] = true
			e.byItself(ctx, request(u))
			n++
		}
	}
	return n
}

// due: the read-only addresses in the log that not every account has asked for, as URLs. First what the app itself asked
// for as one account, which holds that account's objects; then what its pages and scripts name; an address that takes an
// id gets one from an account's own answers.
func due(execs []blackboard.Exec, start string, as map[string]tools.Account) (out []string) {
	at, err := url.Parse(start)
	if err != nil {
		return nil
	}
	origin := at.Scheme + "://" + at.Host
	all, asked := addresses(execs), map[string]bool{}
	for _, a := range all {
		for raw, who := range a.last {
			asked[raw] = len(who) > 1
		}
	}
	add := func(u string) {
		if p, err := url.Parse(u); err == nil && !asked[u] && !slices.Contains(out, u) && !actionRE.MatchString(p.Path) {
			out = append(out, u)
		}
	}
	for _, a := range all {
		if a.settled || !strings.HasPrefix(a.shape, "GET ") {
			continue
		}
		raws := sorted(a.last)
		if slices.ContainsFunc(raws, func(u string) bool { return asked[u] }) {
			continue // one object of a kind is enough
		}
		for _, u := range raws {
			got := false
			for _, st := range a.last[u] {
				got = got || st[0] == '2'
			}
			if got {
				add(u)
				break
			}
		}
	}
	_, unseen, _, _ := untested(execs)
	key := map[string]string{} // what an address calls its id: /users/{username}
	for _, e := range execs {
		for _, p := range tools.APIPaths(e.Out) {
			if m := nameRE.FindStringSubmatch(p); m != nil {
				p, _ = shapeOf("/"+strings.TrimPrefix(strings.TrimPrefix(p, origin), "/"), "")
				key[p] = m[1]
			}
		}
		for _, m := range behind.FindAllStringSubmatch(e.Out, -1) {
			for _, p := range strings.Fields(m[1]) {
				if p = "/" + strings.Trim(p, "/") + "/{id}"; !slices.ContainsFunc(all, func(a *address) bool { return a.shape == "GET "+origin+p }) {
					unseen = append(unseen, p)
				}
			}
		}
	}
	for _, p := range unseen {
		before, after, takes := strings.Cut(p, "/{id}")
		if !takes {
			add(origin + p)
			continue
		}
		if !strings.Contains(after, "{id}") {
			for _, id := range idsFor(execs, origin+before, key[p], as) {
				add(origin + before + "/" + id + after)
			}
		}
	}
	return out
}

type got struct{ who, url, status, body string }

// answers: the different ones that request_as shows for account all.
func answers(out string) (l []got) {
	at := partRE.FindAllStringSubmatchIndex(out, -1)
	for i, m := range at {
		end := len(out)
		if i+1 < len(at) {
			end = at[i+1][0]
		}
		text, _, _ := strings.Cut(out[m[1]:end], "\n\n[osm] ")
		if st := statusRE.FindStringSubmatch(text); st != nil {
			_, body, _ := strings.Cut(text, "\n\n")
			l = append(l, got{out[m[2]:m[3]], out[m[4]:m[5]], st[1], body})
		}
	}
	return l
}

// idsFor: an object's id for each account, from the list at u as that account saw it, or else its own user id. In a list
// of everyone's objects it is that of the object with the account's private value. key: another name of the id, may be "".
func idsFor(execs []blackboard.Exec, u, key string, as map[string]tools.Account) (ids []string) {
	idRE := ownIDRE
	if key != "" {
		idRE = regexp.MustCompile(`"(?:` + regexp.QuoteMeta(key) + `)"\s*:\s*"?([\w.@-]{1,60})`)
	}
	var own []string
	for _, e := range execs {
		if e.Tool != "request_as" || !e.Ran {
			continue
		}
		for _, a := range answers(e.Out) {
			m := idRE.FindStringSubmatch(a.body)
			if m == nil || a.who == "anonymous" || a.status[0] != '2' {
				continue
			}
			for _, v := range as[a.who].Private {
				if before, after, ok := strings.Cut(a.body, v); ok {
					after, _, _ = strings.Cut(after, "}")
					if own := idRE.FindStringSubmatch(before[strings.LastIndex(before, "{")+1:] + v + after); own != nil {
						m = own
						break
					}
				}
			}
			id := m[1]
			if a.url == u && !slices.Contains(ids, id) {
				ids = append(ids, id)
			} else if meRE.MatchString(a.url) && !slices.Contains(own, id) {
				own = append(own, id)
			}
		}
	}
	if len(ids) == 0 {
		return own
	}
	return ids
}

// brief: who got an address, "alice 200, bob 200, anonymous 401", and the notes on it, in fewer words.
func brief(who, notes string) string {
	n, same, own := strings.Count(who, ",")+1, strings.Count(notes, " gets the same as "), 0
	var rest []string
	for _, x := range strings.Split(notes, "; ") {
		a, b, sees := strings.Cut(x, " sees ")
		switch {
		case sees && b == a+"'s private data":
			own++
		case x != "" && (same+1 < n || !strings.Contains(x, " gets the same as ")):
			rest = append(rest, x)
		}
	}
	if same > 0 && same+1 == n {
		rest = append(rest, "all the same")
	}
	if own > 0 {
		rest = append(rest, "with their own private data")
	}
	if len(rest) > 0 {
		who += "; " + strings.Join(rest, "; ")
	}
	return who
}

// digest: what osm's own requests (the log from there on) brought, and what is left for the model. bodies: with the start of each answer.
func digest(execs []blackboard.Exec, from int, bodies bool) string {
	var s strings.Builder
	var ok, none, proven, forms []string
	origin, home, same := "", "", 0 // home: what the start page looks like, which many apps send for any address
	for _, e := range execs[from:] {
		if e.Tool == "crawl" {
			for _, title := range []string{"\nForms:\n", "\nHeld back, as these may change something:\n"} {
				if _, l, has := strings.Cut(e.Out, title); has {
					l, _, _ = strings.Cut(l, "\n\n")
					forms = append(forms, strings.Split(l, "\n")...)
				}
			}
			continue
		}
		for _, l := range strings.Split(e.Out, "\n") {
			if strings.HasPrefix(l, "PROVEN: ") && !slices.Contains(proven, l) {
				proven = append(proven, l)
			}
		}
		for _, m := range sweepRE.FindAllStringSubmatch(e.Out, -1) {
			if !strings.Contains(m[2], " 2") {
				none = append(none, strings.TrimPrefix(m[1], origin)+" ("+m[2]+")")
				continue
			}
			as := answers(e.Out)
			if len(as) > 0 && strings.HasPrefix(strings.TrimSpace(as[0].body), "<") {
				if home == "" {
					home = as[0].body
				} else if len(as) == 1 && as[0].body == home {
					same++
					continue
				}
			}
			if at, err := url.Parse(m[1]); origin == "" && err == nil {
				origin = at.Scheme + "://" + at.Host
				s.WriteString("Addresses at " + origin + ".\n")
			}
			l := cmp.Or(strings.TrimPrefix(m[1], origin), "/") + "  " + brief(m[2], m[3])
			for _, a := range as {
				if t := strings.TrimSpace(a.body); bodies && a.status[0] == '2' && t != "" && t[0] != '<' {
					r := []rune(strings.Join(strings.Fields(t), " "))
					l += "\n    " + string(r[:min(len(r), groundBody)])
					break
				}
			}
			ok = append(ok, l)
		}
	}
	_, unseen, broken, acts := untested(execs)
	list := func(title string, l []string, most int) {
		if len(l) == 0 {
			return
		}
		s.WriteString("\n" + title + ":\n")
		for i, x := range l {
			if i == most || s.Len()+len(x) > groundChars {
				fmt.Fprintf(&s, "- and %d more\n", len(l)-i)
				return
			}
			s.WriteString("- " + x + "\n")
		}
	}
	list("Proven by osm, already recorded as findings", proven, maxListed)
	list("Answered", ok, groundCalls)
	list("Nobody got these", none, maxListed)
	if same > 0 {
		fmt.Fprintf(&s, "\n%d more addresses only gave the start page.\n", same)
	}
	if bodies { // at the end, the reminder has these
		list("Never asked for: they need an id or a parameter, or osm ran out of its own requests", unseen, maxListed)
		list("Only errors: a parameter may be missing", broken, maxListed)
		list("Left alone, as by their name they change something", acts, maxListed)
		list("Forms, and requests held back", forms, maxListed)
	}
	return s.String()
}
