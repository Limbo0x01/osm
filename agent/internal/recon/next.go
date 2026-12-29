package recon

import (
	"cmp"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Todo is something worth doing next. Job is one of the graph's menu (cmd/osm/recon.go has the words), or "lead": the open
// lead with the number Lead.
type Todo struct {
	Job, Kind, Name, Why string
	Lead                 int
	Do                   string // the lead's, e.g. "certs"
}

// Next gives the best next steps on a node of the graph, or for name "" on the whole target: from what is proven there, the
// open leads, the software seen, the addresses its scripts name and what nobody has tested yet. in: the user's scope.
func (m *Map) Next(kind, name string, in func(string) bool, most int) (out []Todo) {
	marks, runs, ends := m.Marks(time.Time{}, in), m.Runs(), m.Endpoints(40)
	m.mu.Lock()
	defer m.mu.Unlock()
	put := func(job, kind, name, why string) { out = append(out, Todo{Job: job, Kind: kind, Name: name, Why: why}) }
	if kind == "security_finding" { // its name is what was proven
		for _, n := range m.Memory {
			if n.Proven && strings.HasPrefix(strings.Join(strings.Fields(n.Text), " "), strings.TrimSuffix(name, "…")) {
				put("report", kind, n.About, "it is proven: the report is next")
				put("prove", kind, n.About, "see whether it still works")
				break
			}
		}
		return out[:min(len(out), most)]
	}
	kindOf := func(a *Asset) string {
		switch {
		case a.Kind == "ip":
			return "ip"
		case a.Name == Apex(a.Name):
			return "domain"
		}
		return "subdomain"
	}
	asked := func(address string) bool {
		_, path, _ := strings.Cut(address, "://")
		return slices.ContainsFunc(m.Steps, func(s Step) bool { return s.Tool != Scripts && strings.Contains(s.Input, path) })
	}
	host := name
	if u, err := url.Parse(name); err == nil && u.Host != "" {
		host = u.Hostname()
	} else if kind == "port" {
		host = name[:max(strings.LastIndexByte(name, ':'), 0)]
	}
	leads := func(about string, most int) {
		for _, l := range m.open() {
			if about != "" && l.About != about || most == 0 {
				continue
			}
			most--
			out = append(out, Todo{Job: "lead", Kind: "lead", Name: l.About, Why: l.Why, Lead: l.ID, Do: l.Do})
		}
	}
	unasked := func(on string, most int) {
		for _, e := range ends {
			if most > 0 && (on == "" || e.Host == on) && Weighty.MatchString(e.path()) && !strings.Contains(e.URL, "/:") && marks[e.Host]&Outside == 0 && !asked(e.URL) {
				most--
				put("access", "url", e.URL, "a script names it and nobody has asked for it")
			}
		}
	}
	if name == "" {
		var hosts []*Asset
		for _, a := range m.Assets {
			if k := marks[a.Name]; k&InScope != 0 && k&(Tested|Dead|Finding) == 0 && k&(Live|Looked) != 0 {
				hosts = append(hosts, a)
			}
		}
		slices.SortStableFunc(hosts, func(x, y *Asset) int {
			a, _ := m.interest(x)
			b, _ := m.interest(y)
			return b - a
		})
		for _, a := range hosts[:min(len(hosts), 3)] {
			_, why := m.interest(a)
			put("test", kindOf(a), a.Name, strings.Join(slices.DeleteFunc([]string{"live, and nobody has tested it", why}, func(s string) bool { return s == "" }), "; "))
		}
		unasked("", 2)
		leads("", most)
		return out[:min(len(out), most)]
	}
	k := marks[host]
	if kind != "url" && kind != "port" {
		if k&Finding != 0 {
			put("report", kind, name, "a bug is proven here")
		}
		if k&Outside != 0 {
			put("known", kind, name, "it is not in your scope, so osm sends it nothing")
		}
	}
	if k&(Outside|Dead) == 0 {
		if kind == "url" && !asked(name) {
			put(map[bool]string{true: "access", false: "curl"}[Weighty.MatchString(name[strings.Index(name, host)+len(host):])], kind, name, "nobody has asked for it yet")
		} else if k&Looked == 0 {
			put("curl", kind, name, "nobody has looked at it")
		} else if k&Tested == 0 {
			why := ""
			if a := m.idx[host]; a != nil {
				_, why = m.interest(a)
			}
			put("test", kind, name, cmp.Or(why, "looked at, not tested"))
		}
		if i := slices.IndexFunc(runs[host].Tech, versionRE.MatchString); i >= 0 && kind != "url" {
			put("runs", kind, name, "it runs "+runs[host].Tech[i])
		}
		if kind != "url" {
			unasked(host, 1)
		}
		if k&Live != 0 && kind != "port" && !slices.ContainsFunc(m.Steps, func(s Step) bool {
			u, err := url.Parse(s.Input)
			return s.Tool == Scripts && err == nil && u.Hostname() == host
		}) {
			put("scripts", kind, name, "its JavaScript isn't read yet")
		}
	}
	leads(host, 2)
	return out[:min(len(out), most)]
}
