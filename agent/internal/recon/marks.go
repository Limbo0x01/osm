package recon

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Mark says how things stand with an asset. The graph shows it, so the values are those of dashboard/engine/src/scene.hpp.
type Mark uint16

const (
	Live    Mark = 1 << iota // it answered a request or a scan
	InScope                  // of the user's scope
	Outside                  // not in it
	Looked                   // osm asked it something
	Tested                   // see tries
	Finding                  // a proof tool has proven something there
	New                      // since the last visit; with Gone: that it went
	Gone                     // it had an address, or answered, and no longer does
	Dead                     // it has no address, or nothing answers there: Gone, or it never did
)

// tries: so many calls to a host count as a test of it; one is enough if the agent also came to a conclusion there.
const tries = 5

var (
	saysRE   = regexp.MustCompile(`(?m)^([^\s:]+\.[^\s:]+): (.*)$`) // "a.acme.test: no address", a line of a lookup or a probe
	downRE   = regexp.MustCompile(`curl: \((?:6|7)\)`)              // no address, nobody listens
	silentRE = regexp.MustCompile(`(?m)^(No web server on 443 and 80|Not touched, out of scope): (.*)$`)
)

// Addresses finds the IP addresses in text, without their ports.
func Addresses(text string) (out []string) {
	for _, w := range strings.FieldsFunc(text, func(r rune) bool { return strings.ContainsRune(" \t\n,;'\"/()", r) }) {
		if ap, err := netip.ParseAddrPort(w); err == nil {
			w = ap.Addr().String()
		}
		if _, err := netip.ParseAddr(w); err == nil && !slices.Contains(out, w) {
			out = append(out, w)
		}
	}
	return out
}

// Marks tells for each asset that isn't somebody else's how things stand. New is what came after since; the zero time: nothing.
func (m *Map) Marks(since time.Time, inScope func(string) bool) map[string]Mark {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.marks(since, inScope)
}

func (m *Map) marks(since time.Time, inScope func(string) bool) map[string]Mark {
	type state struct {
		looked   bool
		calls    int
		dns, web int8 // 1: it was there, -1: no longer or never, 0: nobody asked
		gone     time.Time
	}
	all := map[string]*state{}
	of := func(n string) *state {
		if all[n] == nil {
			all[n] = &state{}
		}
		return all[n]
	}
	says := func(s *state, what *int8, up bool, at time.Time) {
		if up {
			*what, s.gone = 1, time.Time{}
		} else {
			if *what > 0 {
				s.gone = at
			}
			*what = -1
		}
	}
	for _, s := range m.Steps {
		switch s.Tool {
		case "recon_lookup":
			if !strings.HasPrefix(s.Input, "dns ") {
				continue
			}
			for _, l := range saysRE.FindAllStringSubmatch(s.Out, -1) {
				if n := of(l[1]); l[2] == "no address" {
					says(n, &n.dns, false, s.Time)
				} else if !strings.HasPrefix(l[2], "no answer") && !strings.HasPrefix(l[2], "same as any name") {
					says(n, &n.dns, true, s.Time)
				}
			}
		case "recon_probe", "recon_ports":
			skip := map[string]bool{}
			for _, l := range silentRE.FindAllStringSubmatch(s.Out, -1) {
				for _, n := range strings.Fields(strings.ReplaceAll(l[2], ". The user can add them", " ")) {
					if l[1][:2] == "No" && l[1][2] == ' ' {
						says(of(n), &of(n).web, false, s.Time)
					} else {
						skip[n] = true
					}
				}
			}
			for _, n := range append(Names(s.Input), Addresses(s.Input)...) {
				of(n).looked = of(n).looked || !skip[n]
			}
			if s.Tool == "recon_probe" {
				for _, l := range saysRE.FindAllStringSubmatch(s.Out, -1) {
					if strings.HasPrefix(l[2], "http") {
						says(of(l[1]), &of(l[1]).web, true, s.Time)
					}
				}
			}
		case Scripts: // what a request has brought
		case Burp: // what the user browsed there: it answers, but osm has not looked at it
			if n := of(strings.TrimPrefix(s.Input, "burp ")); s.Status == "ok" {
				says(n, &n.web, true, s.Time)
			}
		default:
			on := append(Names(s.Input), Addresses(s.Input)...)
			for _, n := range on {
				of(n).calls++
			}
			if len(on) == 1 && codeRE.MatchString(s.Out) {
				says(of(on[0]), &of(on[0]).web, true, s.Time)
			} else if len(on) == 1 && downRE.MatchString(s.Out) {
				says(of(on[0]), &of(on[0]).web, false, s.Time)
			}
		}
	}
	proven, concluded := map[string]bool{}, map[string]bool{}
	for _, n := range m.Memory {
		if n.Proven {
			proven[n.About] = true
		} else {
			concluded[n.About] = true
		}
	}
	out := map[string]Mark{}
	for _, a := range m.Assets {
		if a.Own == No {
			continue
		}
		s, b := of(a.Name), Mark(0)
		put := func(is bool, k Mark) {
			if is {
				b |= k
			}
		}
		answered := slices.ContainsFunc(a.Notes, func(n string) bool { return pageRE.MatchString(n) || strings.HasPrefix(n, OpenPorts) })
		put(s.gone.IsZero() && (s.web > 0 || s.web == 0 && answered), Live)
		put(!s.gone.IsZero(), Gone)
		open := slices.ContainsFunc(a.Notes, func(n string) bool { return strings.HasPrefix(n, OpenPorts) }) // no web server, but something else
		put(!s.gone.IsZero() || b&Live == 0 && (s.dns < 0 || s.web < 0 && !open), Dead)
		put(s.looked || s.calls > 0, Looked)
		put(s.calls >= tries || s.calls > 0 && concluded[a.Name], Tested)
		put(proven[a.Name], Finding)
		put(!since.IsZero() && (a.Seen.After(since) || s.gone.After(since)), New)
		if (a.Kind == "host" || a.Kind == "domain" || a.Kind == "ip") && inScope != nil {
			in := inScope(a.Name)
			put(in, InScope)
			put(!in, Outside)
		}
		out[a.Name] = b
	}
	return out
}

var (
	serverIn  = regexp.MustCompile(`^(?::\d+ )?https? \d{3}(?: "([^"]*)")?(?: \(((?:[^()]|\([^()]*\))+)\))?`) // `https 200 "Grafana" (nginx/1.18)`
	versionRE = regexp.MustCompile(`[/ ]v?\d.*$`)
	portWhat  = regexp.MustCompile(`(?:^|, )\d{1,5} \S+ ([^,]+)`) // "443 ssl/http Cloudflare http proxy"
)

// tech: what runs there, as its notes say: the name in lower case without a version -> as it was written.
func (a *Asset) tech() map[string]string {
	out := map[string]string{}
	put := func(s string) {
		if k := strings.ToLower(strings.TrimSpace(versionRE.ReplaceAllString(s, ""))); k != "" {
			out[k] = strings.TrimSpace(s)
		}
	}
	for _, n := range a.Notes {
		if g := serverIn.FindStringSubmatch(n); g != nil {
			put(g[2])
			if strings.Contains(n, "panel") {
				put(g[1])
			}
		} else if l, ok := strings.CutPrefix(n, RunsOn); ok {
			for _, x := range strings.Split(l, ", ") {
				put(x)
			}
		} else if ps, ok := strings.CutPrefix(n, OpenPorts); ok {
			for _, g := range portWhat.FindAllStringSubmatch(ps, -1) {
				put(g[1])
			}
		}
	}
	return out
}

// Ask answers a question about how the assets hang together:
// shared: what else has the addresses and certificates of about; same_tech: what else runs its software (without about: that of
// the hosts with a finding; about may also name the software); untested: live hosts in the scope that nobody has tested; gone.
func (m *Map) Ask(q, about string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	at := map[string]int{} // two addresses with the same hosts are one row
	row := func(what string, of []string) {
		if len(of) > 0 {
			more := ""
			if n := len(of) - 25; n > 0 {
				of, more = of[:25], fmt.Sprintf(" and %d more", n)
			}
			is := ": " + strings.Join(of, " ") + more
			if i, ok := at[is]; ok {
				out[i] = strings.TrimSuffix(out[i], is) + ", " + what + is
				return
			}
			at[is], out = len(out), append(out, what+is)
		}
	}
	a, none := m.idx[about], ""
	switch q {
	case "shared":
		if a == nil {
			return about + " is not in the map"
		}
		others := func(rel, to string) []string {
			return slices.DeleteFunc(m.linked(to, rel, true), func(n string) bool { return n == about })
		}
		ips := m.linked(about, "address", false)
		if a.Kind == "ip" {
			ips = []string{about}
		}
		for _, ip := range ips {
			what := "address " + ip
			for _, n := range m.linked(ip, "in network", false) {
				if x := m.idx[n]; x != nil {
					what += " (" + strings.TrimSpace(n+" "+first(x.Notes)) + ")"
				}
			}
			row(what, others("address", ip))
		}
		for _, n := range m.linked(about, "certificate names", false) {
			row("certificate for "+n, others("certificate names", n))
		}
		row("shares a certificate with", append(m.linked(about, "shares a certificate with", false), m.linked(about, "shares a certificate with", true)...))
		none = "nothing in the map shares its addresses or certificates"
		if len(ips) == 0 {
			none += "; its addresses aren't known"
		}
	case "same_tech":
		want := map[string]bool{}
		if a != nil {
			for k := range a.tech() {
				want[k] = true
			}
		} else if about != "" {
			want[strings.ToLower(about)] = true
		} else {
			for _, n := range m.Memory {
				if x := m.idx[n.About]; n.Proven && x != nil {
					for k := range x.tech() {
						want[k] = true
					}
				}
			}
		}
		for _, k := range sortedKeys(want) {
			var on []string
			for _, x := range m.Assets {
				if v, ok := x.tech()[k]; ok && x != a && x.Own != No {
					if strings.ToLower(v) != k {
						on = append(on, x.Name+" ("+v+"),")
					} else {
						on = append(on, x.Name)
					}
				}
			}
			row(k, on)
		}
		none = "no other host is known to run the same; only hosts that recon_probe or recon_ports looked at tell their software"
	case "untested", "gone":
		none = "none that the map knows of"
		marks := m.marks(time.Time{}, m.InScope)
		var on []string
		for _, x := range m.Assets {
			k := marks[x.Name]
			if q == "gone" && k&Gone != 0 || q == "untested" && k&(Live|InScope) == Live|InScope && k&(Tested|Finding) == 0 {
				on = append(on, x.Name)
			}
		}
		row(map[string]string{"untested": "live, in the scope, not tested", "gone": "had an address or answered, and no longer does"}[q], on)
	default:
		return "ask is shared, same_tech, untested or gone"
	}
	if len(out) == 0 {
		return none
	}
	return strings.Join(out, "\n")
}

func sortedKeys[V any](m map[string]V) (out []string) {
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
