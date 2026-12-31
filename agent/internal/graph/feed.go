package graph

import (
	"cmp"
	"encoding/binary"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"osm/internal/recon"
)

// An event frame, as dashboard/docs/PROTOCOL.md describes it.
const (
	opNode, opEdge, opProp, opScan, opEvidence, opEdgeType = 1, 2, 3, 4, 5, 7

	active, refuted                = 0, 2
	observed, inferred, hypothesis = 0, 1, 2

	maxRecords = 8000 // the engine takes 16384
	maxValue   = 8000 // and strings of 8192 bytes

	maxEndpoints = 40 // a host's, of those that its scripts name: the ones worth a look, not a cloud of them
)

type record struct {
	op, status, state, conf                                byte
	aType, a, bType, b, rel, source, scan, evidence, stamp uint32
}

type frame struct {
	ids  map[string]uint32
	strs []string
	recs []record
}

func newFrame() *frame { return &frame{ids: map[string]uint32{"": 0}, strs: []string{""}} }

func (f *frame) str(s string) uint32 {
	if len(s) > maxValue {
		s = strings.ToValidUTF8(s[:maxValue], "")
	}
	i, ok := f.ids[s]
	if !ok {
		i = uint32(len(f.strs))
		f.ids[s], f.strs = i, append(f.strs, s)
	}
	return i
}

func (f *frame) bytes(producer, seq uint64) []byte {
	le := binary.LittleEndian
	pad := func(b []byte) []byte { return append(b, make([]byte, -len(b)&7)...) }
	var lens, text []byte
	for _, s := range f.strs {
		lens, text = le.AppendUint32(lens, uint32(len(s))), append(text, s...)
	}
	text = pad(text)
	var b []byte
	for _, v := range []uint32{0x0146474f, uint32(len(f.strs)), uint32(len(f.recs)), uint32(len(text))} {
		b = le.AppendUint32(b, v)
	}
	b = le.AppendUint64(le.AppendUint64(b, producer), seq)
	b = append(append(b, pad(lens)...), text...)
	for _, r := range f.recs {
		b = append(b, r.op, r.status, r.state, r.conf)
		for _, v := range []uint32{r.aType, r.a, r.bType, r.b, r.rel, r.source, r.scan, r.evidence, r.stamp} {
			b = le.AppendUint32(b, v)
		}
	}
	return b
}

// feed turns a recon map into frames. It remembers what it gave, so the next call gives only what is new.
type feed struct {
	given  map[string]string
	file   string            // of the map: the evidence is kept there
	marked map[string]string // the same for marks, which the engine forgets when it ends
	found  map[string]string // finding -> where it was found; nil: nobody asks
}

var kinds = map[string]string{"org": "organization", "domain": "domain", "host": "subdomain", "ip": "ip", "asn": "asn", "range": "network_range",
	"tenant": "tenant", "repo": "repository"}

// The relations that the engine has a name for. Any other becomes a type of its own: "certificate names" -> CERTIFICATE_NAMES.
var rels = map[string]string{"address": "RESOLVES_TO", "subdomain": "CONTAINS", "announces": "CONTAINS", "in network": "BELONGS_TO"}

// weak relations are conclusions, not something that a source showed.
var weak = map[string]bool{"name matches": true, "shares a certificate with": true, "same organisation as": true, "organisation in the certificate of": true}

var notName = regexp.MustCompile(`[^A-Z0-9]+`)

func relType(s string) string {
	if t := rels[s]; t != "" {
		return t
	}
	t := strings.Trim(notName.ReplaceAllString(strings.ToUpper(s), "_"), "_")
	if t == "" {
		return "RELATED_TO"
	}
	return strings.TrimRight(t[:min(len(t), 40)], "_")
}

// standing: how sure it is that an asset is the target's. A host goes with its domain, as in recon. What nobody has shown
// stays a hypothesis.
func standing(a, domain *recon.Asset) (status, state, conf byte) {
	if a.Kind == "host" && a.Own == recon.Maybe && domain != nil && domain != a {
		a = domain
	}
	switch a.Own {
	case recon.Seed:
		return active, observed, 100
	case recon.Yes:
		return active, observed, 90
	case recon.No:
		return refuted, observed, 90
	}
	return active, hypothesis, 40
}

// above is the name that a host's name hangs on: a.b.test -> b.test.
func above(name string) string {
	_, up, _ := strings.Cut(name, ".")
	return up
}

func pagesOf(s recon.Step) []string {
	switch s.Tool {
	case "http_request", "request_as", "run_shell":
		return urlRE.FindAllString(s.Input, 50)
	case "crawl", recon.Burp:
		return urlRE.FindAllString(s.Input+"\n"+s.Out, 300)
	}
	return nil
}

const maxListed = 3000 // addresses of one host in the page's list

// endpointsOf gives what the map knows of the addresses on host: of each the method, the address without "https://host",
// the status and the type, with tabs between, as far as known. What Burp saw says all four; of osm's own requests and
// crawls only the page is listed, as in the graph: a query can hold a secret.
func endpointsOf(m *recon.Map, host string) (out []string) {
	seen := map[string]bool{}
	put := func(method, addr, status, kind string) {
		u, err := url.Parse(addr)
		if err != nil || !strings.EqualFold(u.Hostname(), host) || len(out) >= maxListed {
			return
		}
		rest := strings.TrimPrefix(addr, "https://"+u.Host)
		pg, _, _ := strings.Cut(rest, "?")
		if key := method + " " + rest; !seen[key] && (method != "" || !seen[pg]) { // a page without a method only if nothing says more of it
			seen[key], seen[pg] = true, true
			out = append(out, strings.Join([]string{method, rest, status, strings.TrimSpace(kind)}, "\t"))
		}
	}
	for _, s := range m.Steps { // Burp's first: they say the most
		if s.Tool != recon.Burp {
			continue
		}
		for _, l := range strings.Split(s.Out, "\n") {
			w := strings.Fields(l)
			if len(w) > 0 && !strings.Contains(w[0], "://") {
				w = append(w, "", "", "")
				put(w[0], w[1], w[2], strings.Join(w[3:], " "))
			} else if len(w) > 0 {
				w = append(w, "", "")
				put("", w[0], w[1], strings.Join(w[2:], " "))
			}
		}
	}
	for _, s := range m.Steps {
		if s.Tool == recon.Burp {
			continue
		}
		for _, raw := range pagesOf(s) {
			if p, _ := page(raw); p != "" {
				put("", p, "", "")
			}
		}
	}
	for _, e := range m.Endpoints(maxListed) {
		put("", e.URL, "", "")
	}
	slices.SortFunc(out, func(a, b string) int {
		x, y := strings.SplitN(a, "\t", 3), strings.SplitN(b, "\t", 3)
		return cmp.Or(strings.Compare(x[1], y[1]), strings.Compare(x[0], y[0]))
	})
	return out
}

// marks tells the engine how things stand with each node: lines for Picture::mark, only those that changed since the last call.
func (d *feed) marks(m *recon.Map, since time.Time, inScope func(string) bool) (out [][]byte) {
	var b []byte
	put := func(kind, name string, k recon.Mark, runs recon.Runs) {
		key := kind + "\t" + name
		now := fmt.Sprintf("%d\t%s\t%s\t%s", k, line(strings.Join(runs.Guards, ", "), 100), line(strings.Join(runs.Tech, ", "), 200), line(strings.Join(runs.OS, ", "), 60))
		if was, ok := d.marked[key]; kind == "" || ok && was == now || !ok && now == "0\t\t\t" {
			return
		}
		d.marked[key] = now
		if b = fmt.Appendf(b, "%s\t%s\n", strings.ReplaceAll(key, "\n", " "), now); len(b) > 1<<19 {
			out, b = append(out, b), nil
		}
	}
	all, runs, kind := m.Marks(since, inScope), m.Runs(), map[string]string{}
	none := recon.Runs{}
	for _, a := range m.Assets {
		if a.Own != recon.No {
			kind[a.Name] = kinds[a.Kind]
			put(kinds[a.Kind], a.Name, all[a.Name], runs[a.Name])
		}
	}
	for _, a := range m.Assets { // the names between, as in frames, and ports, which are where their host is
		for n := above(a.Name); a.Kind == "host" && inScope != nil && kind[recon.Apex(a.Name)] != "" && strings.Count(n, ".") > strings.Count(recon.Apex(a.Name), "."); n = above(n) {
			if kind[n] == "" {
				put("subdomain", n, map[bool]recon.Mark{true: recon.InScope, false: recon.Outside}[inScope(n)], none)
			}
		}
		for _, n := range a.Notes {
			for _, pre := range []string{recon.OpenPorts, recon.ShodanPorts} {
				if ports, ok := strings.CutPrefix(n, pre); ok {
					for _, p := range strings.Split(ports, ", ") {
						num, what, _ := strings.Cut(p, " ")
						on := recon.Runs{}
						if what != "" {
							on.Tech = []string{what}
						}
						put("port", a.Name+":"+num, all[a.Name]&recon.Outside, on)
					}
				}
			}
		}
	}
	first := map[string]bool{}
	url := func(p, host string, at time.Time) {
		if p != "" && kind[host] != "" && !first[p] {
			first[p] = true
			k := all[host] & recon.Outside
			if !since.IsZero() && at.After(since) {
				k |= recon.New
			}
			put("url", p, k, none)
		}
	}
	for _, s := range m.Steps {
		for _, raw := range pagesOf(s) {
			p, host := page(raw)
			url(p, host, s.Time)
		}
	}
	for _, e := range m.Endpoints(maxEndpoints) {
		url(e.URL, e.Host, e.Step.Time)
	}
	for _, n := range m.Memory {
		if n.Proven && !since.IsZero() && n.Time.After(since) && kind[n.About] != "" {
			put("security_finding", line(n.Text, 300), recon.New, none)
		}
	}
	if len(b) > 0 {
		out = append(out, b)
	}
	return out
}

func (d *feed) frames(m *recon.Map) (out []*frame) {
	f := newFrame()
	// put adds records unless the same was given before. They stay in one frame.
	put := func(key, now string, add func()) {
		if was, ok := d.given[key]; ok && was == now {
			return
		}
		d.given[key] = now
		if len(f.recs) > maxRecords {
			out, f = append(out, f), newFrame()
		}
		add()
	}
	scan := "osm " + m.Target
	start := uint32(max(1, m.Opened.Unix()))
	put("scan", m.Opened.String(), func() {
		f.recs = append(f.recs, record{op: opScan, a: f.str(scan), b: f.str(m.Target), stamp: start})
	})
	have := map[string]*recon.Asset{}
	for _, a := range m.Assets {
		have[a.Name] = a
	}
	node := func(a *recon.Asset) (t, v uint32) { return f.str(kinds[a.Kind]), f.str(a.Name) }
	for _, a := range m.Assets {
		if kinds[a.Kind] == "" || a.Name == "" {
			continue
		}
		stamp, source := uint32(max(1, a.Seen.Unix())), ""
		if len(a.Sources) > 0 {
			source = a.Sources[0]
		}
		status, state, conf := standing(a, have[recon.Apex(a.Name)])
		put("a "+a.Name, fmt.Sprint(status, state, conf, a.Own, a.Why), func() {
			t, v := node(a)
			r := record{op: opNode, status: status, state: state, conf: conf, aType: t, a: v, source: f.str(source), scan: f.str(scan), stamp: stamp}
			f.recs = append(f.recs, r)
			if a.Why != "" {
				r.op, r.b, r.rel = opProp, f.str("whose"), f.str(a.Own+": "+a.Why)
				f.recs = append(f.recs, r)
			}
		})
	}
	// Hosts hang on each other as their names do: test, b.test, a.b.test. A name between that no source gave must exist
	// all the same, so it is inferred. It is there from the start: a host found later moves nobody.
	domain := func(a *recon.Asset) *recon.Asset {
		if p := have[recon.Apex(a.Name)]; a.Kind == "host" && p != nil && p.Kind == "domain" && p != a {
			return p
		}
		return nil
	}
	for _, a := range m.Assets {
		p := domain(a)
		if p == nil {
			continue
		}
		for n := above(a.Name); n != p.Name; n = above(n) {
			if have[n] != nil {
				continue
			}
			status, state, conf := standing(p, nil)
			if status == active && state == observed {
				state = inferred
			}
			put("t "+n, fmt.Sprint(status, state), func() {
				f.recs = append(f.recs, record{op: opNode, status: status, state: state, conf: conf, aType: f.str("subdomain"), a: f.str(n), source: f.str("name"), scan: f.str(scan), stamp: uint32(max(1, a.Seen.Unix()))})
			})
		}
	}
	// parent gives the node that a host hangs on.
	parent := func(n string, p *recon.Asset) (t, v uint32) {
		if up := above(n); up != p.Name {
			return f.str("subdomain"), f.str(up)
		}
		return node(p)
	}
	// Then the edges: a node that an edge brings along would count as observed.
	for _, a := range m.Assets {
		if kinds[a.Kind] == "" || a.Name == "" {
			continue
		}
		stamp := uint32(max(1, a.Seen.Unix()))
		if p := domain(a); p != nil {
			for n := a.Name; n != p.Name; n = above(n) {
				put("n "+n, "", func() {
					pt, pv := parent(n, p)
					f.recs = append(f.recs, record{op: opEdge, conf: 100, aType: pt, a: pv, bType: f.str("subdomain"), b: f.str(n), rel: f.str("CONTAINS"), source: f.str("name"), scan: f.str(scan), stamp: stamp})
				})
			}
		}
		for _, n := range a.Notes {
			ports, ok := strings.CutPrefix(n, recon.OpenPorts)
			if !ok {
				continue
			}
			for _, p := range strings.Split(ports, ", ") {
				num, what, _ := strings.Cut(p, " ")
				if i, err := strconv.Atoi(num); err != nil || i < 1 || i > 65535 { // the rest of a product's name, or cut off
					continue
				}
				put("p "+a.Name+" "+num, what, func() {
					t, v := node(a)
					r := record{op: opEdge, conf: 95, aType: t, a: v, bType: f.str("port"), b: f.str(a.Name + ":" + num), rel: f.str("HOSTS"), source: f.str("recon_ports"), scan: f.str(scan), stamp: stamp}
					f.recs = append(f.recs, r)
					if what != "" {
						r.op, r.aType, r.a, r.bType, r.b, r.rel = opProp, r.bType, r.b, 0, f.str("service"), f.str(what)
						f.recs = append(f.recs, r)
					}
				})
			}
		}
	}
	// The pages that the agent asked for, and what they answered.
	for _, s := range m.Steps {
		found := pagesOf(s)
		said := ""
		if a := answerRE.FindAllStringSubmatch(s.Out, -1); len(a) > 0 && s.Tool != "crawl" && len(found) == 1 {
			said = a[len(a)-1][1]
		}
		for _, raw := range found {
			p, host := page(raw)
			a := have[host]
			if a == nil || kinds[a.Kind] == "" || p == "" {
				continue
			}
			t, v := node(a)
			r := record{op: opEdge, conf: 100, aType: t, a: v, bType: f.str("url"), b: f.str(p), rel: f.str("CONTAINS"), source: f.str(s.Tool), scan: f.str(scan), stamp: uint32(max(1, s.Time.Unix()))}
			put("u "+p, "", func() { f.recs = append(f.recs, r) })
			if said != "" {
				put("us "+p, said, func() {
					f.recs = append(f.recs, record{op: opProp, conf: 100, aType: f.str("url"), a: f.str(p), b: f.str("status"), rel: f.str(said), source: f.str(s.Tool), scan: f.str(scan), stamp: r.stamp})
				})
			}
		}
	}
	// What scripts name, and nobody has asked for yet: see-through.
	for _, e := range m.Endpoints(maxEndpoints) {
		p, a := e.URL, have[e.Host]
		if _, asked := d.given["u "+p]; asked || a == nil || kinds[a.Kind] == "" {
			continue
		}
		put("j "+p, "", func() {
			t, v := node(a)
			r := record{op: opNode, state: inferred, conf: 60, aType: f.str("url"), a: f.str(p), source: f.str("JavaScript"), scan: f.str(scan), stamp: uint32(max(1, e.Step.Time.Unix()))}
			f.recs = append(f.recs, r)
			from := r
			from.op, from.b, from.rel = opProp, f.str("named in"), f.str(line(strings.SplitN(e.Step.Input, "?", 2)[0], 300))
			f.recs = append(f.recs, from)
			r.op, r.aType, r.a, r.bType, r.b, r.rel = opEdge, t, v, r.aType, r.a, f.str("CONTAINS")
			f.recs = append(f.recs, r)
		})
	}
	// Ports that only Shodan saw, some time ago: nobody has checked them, so they are see-through. After the scans, which know better.
	for _, a := range m.Assets {
		for _, n := range a.Notes {
			ports, ok := strings.CutPrefix(n, recon.ShodanPorts)
			if !ok || kinds[a.Kind] == "" {
				continue
			}
			for _, num := range strings.Split(ports, ", ") {
				_, scanned := d.given["p "+a.Name+" "+num]
				if i, err := strconv.Atoi(num); err != nil || i < 1 || i > 65535 || scanned {
					continue
				}
				put("s "+a.Name+" "+num, "", func() {
					t, v := node(a)
					r := record{op: opNode, state: inferred, conf: 60, aType: f.str("port"), a: f.str(a.Name + ":" + num), source: f.str("Shodan"), scan: f.str(scan), stamp: uint32(max(1, a.Seen.Unix()))}
					f.recs = append(f.recs, r)
					r.op, r.aType, r.a, r.bType, r.b, r.rel = opEdge, t, v, r.aType, r.a, f.str("HOSTS")
					f.recs = append(f.recs, r)
				})
			}
		}
	}
	for _, n := range m.Memory { // what a proof tool has proven
		a, claim := have[n.About], line(n.Text, 300)
		if !n.Proven || a == nil || kinds[a.Kind] == "" {
			continue
		}
		if d.found != nil {
			d.found[claim] = a.Name
		}
		put("f "+a.Name+" "+claim, "", func() {
			t, v := node(a)
			r := record{op: opNode, conf: 100, aType: f.str("security_finding"), a: f.str(claim), source: f.str("proof"), scan: f.str(scan), stamp: uint32(max(1, n.Time.Unix()))}
			f.recs = append(f.recs, r)
			if n.Proof != "" {
				p := r
				p.op, p.b, p.rel = opProp, f.str("proof"), f.str(line(n.Proof, 1000))
				f.recs = append(f.recs, p)
			}
			r.op, r.aType, r.a, r.bType, r.b, r.rel = opEdge, t, v, r.aType, r.a, f.str("AFFECTED_BY")
			f.recs = append(f.recs, r)
		})
	}
	// What Burp's scanner reports is nobody's finding yet: one see-through node of a kind for all the hosts it is said of.
	// It turns solid when osm has shown it of one of them, and dark when every lead about it is closed without that.
	type standing struct{ status, state byte }
	said := map[string]standing{}
	for _, l := range m.Leads {
		if claim := l.Reported(); claim != "" && have[l.About] != nil {
			now, ok := said[claim]
			switch {
			case l.State == "yes":
				now = standing{active, observed}
			case l.State == "open" && now.state != observed || !ok:
				now = standing{map[bool]byte{true: active, false: refuted}[l.State == "open"], hypothesis}
			}
			said[claim] = now
		}
	}
	for _, l := range m.Leads {
		claim, a := l.Reported(), have[l.About]
		if claim == "" || a == nil || kinds[a.Kind] == "" {
			continue
		}
		rec := func(op byte) record { // made where it is added: put may have begun another frame
			return record{op: op, status: said[claim].status, state: said[claim].state, conf: 40, aType: f.str("vulnerability"), a: f.str(claim), source: f.str(recon.Burp), scan: f.str(scan), stamp: start}
		}
		put("b "+claim, fmt.Sprint(said[claim]), func() { f.recs = append(f.recs, rec(opNode)) })
		put("b "+claim+" "+a.Name, "", func() {
			e := rec(opEdge)
			e.bType, e.b, e.rel = e.aType, e.a, f.str("AFFECTED_BY")
			e.aType, e.a = node(a)
			f.recs = append(f.recs, e)
		})
	}
	for _, l := range m.Links {
		from, to := have[l.From], have[l.To]
		if from == nil || to == nil || kinds[from.Kind] == "" || kinds[to.Kind] == "" {
			continue
		}
		if l.Rel == "certificate names" && (strings.HasSuffix(l.To, "."+l.From) || strings.HasSuffix(l.From, "."+l.To)) {
			continue // the names say so already, and the line would run past the hosts between
		}
		put("l "+l.From+"\x00"+l.Rel+"\x00"+l.To, "", func() {
			ev, stamp, source := "", start, ""
			if l.Step > 0 && l.Step <= len(m.Steps) {
				s := m.Steps[l.Step-1]
				ev, stamp, source = fmt.Sprintf("%s step %d", m.Target, l.Step), uint32(max(1, s.Time.Unix())), s.Tool
				f.recs = append(f.recs, record{op: opEvidence, a: f.str(ev), b: f.str("output"), rel: f.str(fmt.Sprintf("%s#step=%d", d.file, l.Step)), source: f.str(source), scan: f.str(scan), stamp: stamp})
			}
			rel := f.str(relType(l.Rel))
			f.recs = append(f.recs, record{op: opEdgeType, a: rel, stamp: stamp}) // no harm if it is known
			ft, fv := node(from)
			tt, tv := node(to)
			if p := domain(to); l.Rel == "subdomain" && p == from {
				ft, fv = parent(to.Name, p)
			}
			state, conf := byte(observed), byte(90)
			if weak[l.Rel] {
				state, conf = inferred, 60
			}
			f.recs = append(f.recs, record{op: opEdge, state: state, conf: conf, aType: ft, a: fv, bType: tt, b: tv, rel: rel, source: f.str(source), scan: f.str(scan), evidence: f.str(ev), stamp: stamp})
		})
	}
	if len(f.recs) > 0 {
		out = append(out, f)
	}
	return out
}
