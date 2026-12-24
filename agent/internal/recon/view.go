package recon

import (
	"cmp"
	"encoding/csv"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Lists are the map's names, addresses and ports as other programs read them, a line each: names (theirs), targets (those that
// are alive and in the scope), ports (host:port, scanned open) and urls (pages that answered).
func (m *Map) Lists() map[string][]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lists()
}

func (m *Map) lists() map[string][]string {
	out := map[string][]string{}
	put := func(list, s string) {
		if !slices.Contains(out[list], s) {
			out[list] = append(out[list], s)
		}
	}
	for _, a := range m.Assets {
		if a.Kind != "host" && a.Kind != "domain" && a.Kind != "ip" {
			continue
		}
		in := m.InScope != nil && m.InScope(a.Name)
		if a.Kind != "ip" && m.ours(a.Name) {
			put("names", a.Name)
			if in && len(m.linked(a.Name, "address", false)) > 0 {
				put("targets", a.Name)
			}
		}
		if !in { // the other lists are for sending requests
			continue
		}
		for _, n := range a.Notes {
			if g := pageRE.FindStringSubmatch(n); g != nil {
				put("urls", g[2]+"://"+a.Name+strings.TrimSpace(g[1])+"/")
			} else if ps, ok := strings.CutPrefix(n, OpenPorts); ok {
				for _, g := range portRE.FindAllStringSubmatch(ps, -1) {
					put("ports", a.Name+":"+g[1])
				}
			}
		}
	}
	return out
}

// Table is hosts.csv: a line per domain and host.
func (m *Map) Table() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.table()
}

func (m *Map) table() string {
	rows := [][]string{{"name", "kind", "theirs", "in_scope", "addresses", "networks", "answer", "open_ports", "certificate_ended", "notes", "found_by", "first_seen"}}
	for _, a := range m.Assets {
		if a.Kind != "host" && a.Kind != "domain" {
			continue
		}
		own := map[string]string{Seed: "yes", Yes: "yes", No: "no", Maybe: "not clear"}[a.Own]
		if a.Own == Maybe && m.ours(a.Name) {
			own = "yes"
		}
		in := "no"
		if m.InScope != nil && m.InScope(a.Name) {
			in = "yes"
		}
		ips := m.linked(a.Name, "address", false)
		var nets, pages, ports, ended, notes []string
		for _, ip := range ips {
			for _, as := range m.linked(ip, "in network", false) {
				if n := strings.TrimSpace(as + " " + first(m.idx[as].Notes)); !slices.Contains(nets, n) {
					nets = append(nets, n)
				}
			}
		}
		for _, n := range a.Notes {
			if p, ok := strings.CutPrefix(n, OpenPorts); ok {
				ports = append(ports, p)
			} else if e, ok := strings.CutPrefix(n, Ended); ok {
				ended = append(ended, e)
			} else if pageRE.MatchString(n) {
				pages = append(pages, n)
			} else {
				notes = append(notes, n)
			}
		}
		rows = append(rows, []string{a.Name, a.Kind, own, in, strings.Join(ips, " "), strings.Join(nets, "; "), strings.Join(pages, "; "),
			strings.Join(ports, "; "), strings.Join(ended, " "), strings.Join(notes, "; "), strings.Join(a.Sources, " "), a.Seen.Format("2006-01-02")})
	}
	return csvText(rows)
}

// csvText: a page's title can be a formula for whoever opens the table, so a cell never starts like one.
func csvText(rows [][]string) string {
	var b strings.Builder
	w := csv.NewWriter(&b)
	for _, r := range rows {
		for i, c := range r {
			if c != "" && strings.ContainsRune("=+-@\t\r", rune(c[0])) {
				r[i] = "'" + c
			}
		}
		w.Write(r)
	}
	w.Flush()
	return b.String()
}

// files: the results as people and programs use them: tables to sort, lists with a line each. mu is held.
func (m *Map) files() map[string]string {
	out := map[string]string{"names.txt": "", "targets.txt": "", "ports.txt": "", "urls.txt": "", "hosts.csv": m.table()}
	for k, l := range m.lists() {
		out[k+".txt"] = strings.Join(l, "\n") + "\n"
	}
	rows := [][]string{{"id", "score", "do", "about", "why", "state", "result"}}
	for _, l := range m.Leads {
		rows = append(rows, []string{fmt.Sprint(l.ID), fmt.Sprint(l.Score), l.Do, l.About, l.Why, l.State, cmp.Or(l.Proof, l.Result)})
	}
	out["leads.csv"] = csvText(rows)
	return out
}

// Unasked: names of theirs that no lookup and no look was about, best first.
func (m *Map) Unasked() (out []string) {
	m.mu.Lock()
	asked := " "
	for _, s := range m.Steps {
		if s.Tool == "recon_lookup" || s.Tool == "recon_probe" || s.Tool == "recon_ports" {
			asked += s.Input + " "
		}
	}
	for _, a := range m.Assets {
		if a.Kind == "host" && m.ours(a.Name) && !strings.Contains(asked, " "+a.Name+" ") && len(m.linked(a.Name, "address", false)) == 0 {
			out = append(out, a.Name)
		}
	}
	m.mu.Unlock()
	return m.Rank(out)
}

// Check compares a report with what was seen: names and addresses that stand nowhere in it, and domains it would add to the
// scope although nobody showed that they are the target's.
func (m *Map) Check(report, seen string) (unknown, unproven []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var b strings.Builder
	b.WriteString(seen)
	for _, a := range m.Assets {
		b.WriteString("\n" + a.Name)
	}
	for _, s := range m.Steps {
		b.WriteString("\n" + s.Input + "\n" + s.Out)
	}
	seen = strings.ToLower(b.String())
	for _, n := range append(Names(report), ipRE.FindAllString(report, -1)...) {
		if !strings.Contains(seen, n) && !slices.Contains(unknown, n) {
			unknown = append(unknown, n)
		}
	}
	for _, l := range strings.Split(report, "\n") {
		if _, list, ok := strings.Cut(l, "/scope "); ok {
			for _, n := range Names(list) {
				if x := Apex(n); !m.ours(x) && !m.ours(n) && !slices.Contains(unproven, x) && !(m.InScope != nil && m.InScope(n)) {
					unproven = append(unproven, x)
				}
			}
		}
	}
	return unknown, unproven
}

var ipRE = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)

// OpenPorts starts the note about a scan: "open ports: 22 ssh OpenSSH 9.6, 443 https".
const OpenPorts = "open ports: "

// ShodanPorts starts the note about ports that Shodan once saw: "Shodan saw ports 80, 443".
const ShodanPorts = "Shodan saw ports "

var (
	pageRE = regexp.MustCompile(`^(:\d+ )?(https?) \d{3}`) // ":8443 https 200 ..."
	portRE = regexp.MustCompile(`(?:^|, )(\d{1,5})(?: |,|$)`)
)

func opens(ls []*Lead) string {
	var b strings.Builder
	ls = slices.Clone(ls)
	slices.SortStableFunc(ls, func(x, y *Lead) int { return y.Score - x.Score })
	for i, l := range ls {
		if i == 5 {
			fmt.Fprintf(&b, "\n  and %d more (recon_map)", len(ls)-i)
			break
		}
		b.WriteString("\n  " + l.String())
	}
	return b.String()
}

func (l *Lead) String() string {
	s := fmt.Sprintf("#%d [%d] %s", l.ID, l.Score, l.Do)
	if l.About != "" && !(l.Do == "judge" && strings.Contains(l.Why, l.About)) {
		s += " " + l.About
	}
	return s + ": " + l.Why
}

// Open leads, best first. What failed can be tried again, last.
func (m *Map) open() (ls []*Lead) {
	for _, l := range m.Leads {
		if l.State == "open" {
			ls = append(ls, l)
		}
	}
	slices.SortStableFunc(ls, func(x, y *Lead) int { return cmp.Or(y.Score-x.Score, x.ID-y.ID) })
	return ls
}

// Worth: the open leads from min up, best first, one line each.
func (m *Map) Worth(min, most int) (out []string, more int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, l := range m.open() {
		if l.Score < min {
			continue
		}
		if len(out) < most {
			out = append(out, l.String())
		} else {
			more++
		}
	}
	return out, more
}

// Looked: at least one lookup or request was made in this session.
func (m *Map) Looked() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.Steps) > 0 && m.Steps[len(m.Steps)-1].Time.After(m.Opened)
}

// Outside: live hosts of theirs that look interesting and that the scope doesn't hold, best first.
func (m *Map) Outside(most int) (out []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var hs []*Asset
	for _, a := range m.Assets {
		if s, _ := m.interest(a); a.Kind == "host" && s >= 60 && m.ours(a.Name) && len(m.linked(a.Name, "address", false)) > 0 && (m.InScope == nil || !m.InScope(a.Name)) {
			hs = append(hs, a)
		}
	}
	slices.SortStableFunc(hs, func(x, y *Asset) int { a, _ := m.interest(x); b, _ := m.interest(y); return b - a })
	for _, a := range hs[:min(len(hs), most)] {
		out = append(out, a.Name)
	}
	return out
}

func (m *Map) count(kind string, own ...string) (n int) {
	for _, a := range m.Assets {
		if a.Kind == kind && (len(own) == 0 || slices.Contains(own, a.Own) || kind == "host" && m.ours(a.Name)) {
			n++
		}
	}
	return n
}

// networks: hosts per network holder (Jason keeps Amass for this table alone).
func (m *Map) networks() (out []string) {
	hosts := map[string][]string{}
	var order []string
	for _, a := range m.Assets {
		if a.Kind != "host" && a.Kind != "domain" || !m.ours(a.Name) {
			continue
		}
		for _, ip := range m.linked(a.Name, "address", false) {
			n := "?"
			for _, as := range m.linked(ip, "in network", false) {
				n = as + " " + first(m.idx[as].Notes)
			}
			if hosts[n] == nil {
				order = append(order, n)
			}
			if !slices.Contains(hosts[n], a.Name) {
				hosts[n] = append(hosts[n], a.Name)
			}
		}
	}
	slices.SortStableFunc(order, func(x, y string) int { return len(hosts[y]) - len(hosts[x]) })
	for _, n := range order {
		h := hosts[n]
		line := fmt.Sprintf("%s: %d", n, len(h))
		if len(h) <= 3 {
			line += " (" + strings.Join(h, ", ") + ")"
		}
		out = append(out, line)
	}
	return out
}

func (m *Map) names(kind, own string, most int) string {
	var l []string
	for _, a := range m.Assets {
		if a.Kind == kind && a.Own == own {
			l = append(l, a.Name)
		}
	}
	if n := len(l) - most; n > 0 {
		l = append(l[:most], fmt.Sprintf("+%d", n))
	}
	return strings.Join(l, ", ")
}

// View: the investigation for the model, best leads first, in at most max chars.
func (m *Map) View(max int) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var b strings.Builder
	fmt.Fprintf(&b, "Investigation of %s: %d domains and %d networks confirmed, %d hosts, %d steps.", m.Target,
		m.count("domain", Seed, Yes), m.count("asn", Seed, Yes), m.count("host", Yes, Seed), len(m.Steps))
	line := func(title, s string) {
		if s != "" {
			b.WriteString("\n" + title + ": " + s)
		}
	}
	yes := strings.Trim(m.names("domain", Seed, 5)+", "+m.names("domain", Yes, 12), ", ")
	line("Theirs", strings.Trim(yes+", "+m.names("asn", Yes, 8)+", "+m.names("range", Yes, 8), ", "))
	line("Not clear whose", strings.Trim(m.names("domain", Maybe, 8)+", "+m.names("asn", Maybe, 5), ", "))
	line("Not theirs", m.names("domain", No, 6))
	if n := m.networks(); len(n) > 0 {
		line("Hosts by network", strings.Join(n[:min(len(n), 8)], "; "))
	}
	var down []string
	for _, l := range m.Leads {
		if l.State == "failed" {
			down = append(down, fmt.Sprintf("#%d %s %s", l.ID, l.Do, l.About))
		}
	}
	if len(down) > 0 {
		line("The source didn't answer, so nothing is known (try again)", strings.Join(down[:min(len(down), 5)], "; "))
	}
	ls := m.open()
	b.WriteString("\nOpen leads, best first:")
	if len(ls) == 0 {
		b.WriteString(" none")
	}
	for i, l := range ls {
		s := "\n  " + l.String()
		if b.Len()+len(s) > max-60 {
			fmt.Fprintf(&b, "\n  and %d more", len(ls)-i)
			break
		}
		b.WriteString(s)
	}
	return b.String()
}

// About: everything the map holds on one asset.
func (m *Map) About(name string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	a := m.idx[name]
	if a == nil {
		return name + " is not in the map"
	}
	own := a.Own
	if a.Kind == "host" && a.Own == Maybe && m.ours(name) {
		own = "yes, under " + Apex(name)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s (%s), theirs: %s", a.Name, a.Kind, strings.TrimSpace(own+" "+a.Why))
	fmt.Fprintf(&b, "\nsources: %s, first seen %s", strings.Join(a.Sources, ", "), a.Seen.Format("2006-01-02"))
	for _, n := range a.Notes {
		b.WriteString("\n- " + n)
	}
	b.WriteString(m.remembered(name))
	n := 0
	for _, l := range m.Links {
		if l.From == name || l.To == name {
			if n++; n <= 25 {
				fmt.Fprintf(&b, "\n%s -%s-> %s (step %d)", l.From, l.Rel, l.To, l.Step)
			}
		}
	}
	if n > 25 {
		fmt.Fprintf(&b, "\nand %d more links", n-25)
	}
	for _, l := range m.Leads {
		if slices.Contains(strings.Fields(l.About), name) {
			fmt.Fprintf(&b, "\nlead %s [%s] %s", l, l.State, l.Result)
		}
	}
	return b.String()
}

// markdown is the user's copy of the map (Jason exports his mind map the same way). mu is held.
func (m *Map) markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Recon: %s\n\n%d assets, %d steps. Theirs unless it says otherwise; \"not clear\" was never confirmed.\n", m.Target, len(m.Assets), len(m.Steps))
	for _, k := range [][2]string{{"org", "Organisations"}, {"domain", "Domains"}, {"asn", "Networks"}, {"range", "Address ranges"}, {"host", "Hosts"}, {"repo", "Code"}} {
		var ls []string
		for _, a := range m.Assets {
			if a.Kind != k[0] || a.Own == No {
				continue
			}
			l := "- " + a.Name
			if a.Own == Maybe && !m.ours(a.Name) && a.Kind != "repo" {
				l += " (not clear whose)"
			}
			if a.Seen.After(m.Opened) && len(m.Steps) > 0 && m.Steps[0].Time.Before(m.Opened) {
				l += " **new**"
			}
			if ips := m.linked(a.Name, "address", false); len(ips) > 0 {
				l += ": " + strings.Join(ips[:min(len(ips), 4)], ", ")
			}
			ls = append(ls, l+"  \n  "+strings.Join(append([]string{"from " + strings.Join(a.Sources, ", ")}, a.Notes...), "; "))
		}
		if len(ls) > 0 {
			fmt.Fprintf(&b, "\n## %s (%d)\n\n%s\n", k[1], len(ls), strings.Join(ls, "\n"))
		}
	}
	if shots, _ := filepath.Glob(filepath.Join(m.Shots(), "*.png")); len(shots) > 0 {
		b.WriteString("\n## Screenshots\n")
		for _, p := range shots {
			fmt.Fprintf(&b, "\n%s\n\n![](<%s/%s>)\n", strings.TrimSuffix(filepath.Base(p), ".png"), filepath.Base(m.Shots()), filepath.Base(p))
		}
	}
	if len(m.Memory) > 0 {
		b.WriteString("\n## What osm remembers\n")
		for _, n := range m.Memory {
			fmt.Fprintf(&b, "\n- %s, %s, %s: %s", n.About, n.Time.Format("2006-01-02"), map[bool]string{true: "**proven**", false: "the agent's conclusion"}[n.Proven], strings.TrimSpace(n.Text+" "+n.Proof))
		}
		b.WriteString("\n")
	}
	if n := m.networks(); len(n) > 0 {
		b.WriteString("\n## Hosts by network\n\n- " + strings.Join(n, "\n- ") + "\n")
	}
	for _, s := range []struct {
		title  string
		states []string
	}{{"Still open", []string{"open"}}, {"Answered", []string{"yes", "no", "dropped"}}, {"The source didn't answer", []string{"failed"}}} {
		var ls []string
		for _, l := range m.Leads {
			if slices.Contains(s.states, l.State) {
				ls = append(ls, strings.TrimSpace("- "+l.String()+" **"+l.State+"** "+cmp.Or(l.Proof, l.Result)))
			}
		}
		if len(ls) > 0 {
			fmt.Fprintf(&b, "\n## %s (%d)\n\n%s\n", s.title, len(ls), strings.Join(ls, "\n"))
		}
	}
	return b.String()
}
