package tools

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"osm/internal/recon"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// The public sources of recon_lookup. They run outside the sandbox, so each one goes to a fixed service, never to the
// target, and what may be asked is checked in reconLookup: a question must not carry anything else out.

// answer is what a source said: text for the model and as evidence, facts for the map.
type answer struct {
	text     string
	status   string // ok, empty, failed
	facts    []recon.Fact
	resolved []string            // hosts that have an address
	signs    map[string][]string // host -> what its page looks like
}

// name puts a host name that turned up next to from in the answer: a host if its domain is known to be theirs or is
// from's own, else only the domain, whose owner is then a question.
func (a *answer) name(m *recon.Map, from, rel, n, note string) {
	n, kind := recon.Normal(n)
	if kind != "host" && kind != "domain" || n == from {
		return
	}
	x := recon.Apex(n)
	if x == recon.Apex(from) || m.Ours(x) {
		a.facts = append(a.facts, recon.Fact{From: from, Rel: rel, To: n, Kind: kind, Note: note})
	} else if !recon.Provider(x) || recon.Alike(x, m.Target) {
		a.facts = append(a.facts, recon.Fact{From: from, Rel: rel, To: x, Kind: "domain", Note: note})
	}
}

var reconSources = map[string]func(*Tools, context.Context, *recon.Map, string) answer{
	"owner": (*Tools).srcOwner,
	"asn":   (*Tools).srcASN, "related": (*Tools).srcRelated, "ranges": (*Tools).srcRanges, "dns": (*Tools).srcDNS,
	"certs": (*Tools).srcCerts, "subdomains": (*Tools).srcSubdomains, "ports": (*Tools).srcPorts,
	"tenant": (*Tools).srcTenant, "github": (*Tools).srcGitHub, "archive": (*Tools).srcArchive,
}

const (
	dnsMost   = 20 // names in one dns lookup
	portsMost = 64 // addresses in one ports lookup
	factsMost = 400
)

var (
	repoRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}$`)
	termRE = regexp.MustCompile(`^[\pL\pN][\pL\pN .,&'()-]{1,59}$`)
)

func (t *Tools) reconLookup(ctx context.Context, m *recon.Map, source, about string) Result {
	in := source + " " + about
	f := reconSources[source]
	if f == nil {
		return t.refuse(in, "source is one of "+strings.Join(sortedNames(reconSources), ", "))
	}
	q, left, why := reconQuestion(m, source, about)
	if why == "" && t.maskLogins(q) != q {
		why = "it holds a login"
	}
	if why != "" {
		return t.refuse(in, why)
	}
	in = source + " " + q
	s, ok := m.Earlier("recon_lookup", in)
	if ok && source == "archive" && s.Status == "ok" { // its files went with the conversation that asked
		_, err := os.Stat(filepath.Join(t.Box.Spill, "js", "archive-"+q))
		ok = err == nil
	}
	if ok {
		return Result{Input: in, Out: fmt.Sprintf("(asked already today, step %d, %s) ", s.ID, s.Status) + t.Box.Limit(s.Out, 0)}
	}
	start := time.Now()
	wait := 3 * time.Minute
	if source == "subdomains" { // it may have to wait for its turn
		wait = 10 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	a := f(t, ctx, m, q)
	if len(a.facts) > factsMost {
		a.facts = a.facts[:factsMost]
		a.text += fmt.Sprintf("\n(only the first %d went into the map)", factsMost)
	}
	if ctx.Err() != nil && a.status == "" {
		a.status, a.text = "failed", "stopped before it answered"
	}
	about = q
	if left != "" {
		a.text += "\n(" + left + ")"
	}
	if source == "dns" && !strings.Contains(q, " ") && recon.Apex(q) != q {
		if ls := m.Unresolved(recon.Apex(q), 8); len(ls) > 3 {
			a.text += "\n(one dns lookup takes 20 names. Not asked yet: " + strings.Join(ls, " ") + ")"
		}
	}
	if source == "asn" && recon.Alike(m.Target, q) { // the target's name in another spelling
		m.Close("asn", m.Target, a.status, "asked as "+q, 0)
	}
	do := source
	if source == "subdomains" && strings.Contains(q, " ") { // one tool's quick list: the lead to ask them all stays open
		do = ""
	}
	return t.reconDone(m, "recon_lookup", in, do, about, source, a, time.Since(start))
}

// reconQuestion: what goes to the service for about, what of it doesn't, or why nothing does.
func reconQuestion(m *recon.Map, source, about string) (q, left, why string) {
	if source == "dns" || source == "ports" {
		return reconList(m, source, about)
	}
	q, why = reconOne(m, source, about)
	return q, "", why
}

func reconInside(n, kind string) bool {
	switch kind {
	case "ip":
		a, _ := netip.ParseAddr(n)
		return !public(a)
	case "range":
		p, _ := netip.ParsePrefix(n)
		return !public(p.Addr())
	case "host", "domain":
		return insideName.MatchString(n)
	}
	return false
}

const reconPrivate = "private and internal addresses and names are not looked up in public services"

func reconOne(m *recon.Map, source, about string) (q, why string) {
	one, kind := recon.Normal(about)
	if reconInside(one, kind) {
		return "", reconPrivate
	}
	switch source {
	case "owner":
		switch kind {
		case "domain", "host":
			return recon.Apex(one), ""
		case "ip", "asn":
			return one, ""
		}
		return "", "owner takes a domain, an IP address or an AS number"
	case "asn":
		if kind == "ip" {
			return one, ""
		}
		if kind == "domain" || kind == "host" {
			one, _, _ = strings.Cut(recon.Apex(one), ".")
			return one, ""
		}
		if kind != "" || !termRE.MatchString(about) {
			return "", "asn takes a company's name or an address. For an AS number: related, ranges"
		}
		return about, ""
	case "related", "ranges":
		if kind != "asn" {
			return "", source + " takes an AS number, such as AS64500"
		}
		return one, ""
	case "certs":
		if kind == "" && termRE.MatchString(about) {
			return about, ""
		}
		fallthrough
	case "subdomains":
		// "domain subfinder" asks that one tool only, for a quick list.
		if f := strings.Fields(about); len(f) == 2 {
			if !slices.Contains([]string{"subfinder", "bbot", "amass"}, f[1]) {
				return "", "subdomains takes a domain, or a domain and one of subfinder, bbot, amass"
			}
			one, kind = recon.Normal(f[0])
			if reconInside(one, kind) {
				return "", reconPrivate
			}
			if kind != "domain" && kind != "host" {
				return "", "subdomains takes a domain"
			}
			return recon.Apex(one) + " " + f[1], ""
		}
		fallthrough
	case "tenant":
		if kind != "domain" && kind != "host" {
			return "", source + " takes a domain"
		}
		if one = recon.Apex(one); len(one) > 80 {
			return "", "that is no domain"
		}
		return one, ""
	case "github":
		if repoRE.MatchString(about) {
			if _, ok := m.Get(about); !ok {
				return "", "that repo is not in the map: look up a domain first"
			}
			return about, ""
		}
		if kind != "domain" && kind != "host" {
			return "", "github takes a domain, a host name, or a repo from the map"
		}
	case "archive":
		if kind != "domain" && kind != "host" {
			return "", "archive takes a domain or a host name"
		}
	}
	if source == "github" || source == "archive" {
		if _, ok := m.Get(one); !ok && !m.Ours(one) && !m.Known(recon.Apex(one)) {
			return "", one + " is not in the map and not under a domain in it: look up certs of " + recon.Apex(one) + " first, which tells whether it exists"
		}
		return one, ""
	}
	return "", source + " takes one name"
}

// reconList: names or addresses. One that can't be asked about doesn't stop the others.
func reconList(m *recon.Map, source, about string) (q, left, why string) {
	var qs, not, late []string
	most := map[string]int{"dns": dnsMost, "ports": portsMost}[source]
	for _, w := range strings.FieldsFunc(about, func(r rune) bool { return r == ' ' || r == ',' }) {
		n, k := recon.Normal(w)
		switch {
		case reconInside(n, k):
			return "", "", reconPrivate
		case k == "host" || k == "domain":
			if _, ok := m.Get(n); !ok && !m.Ours(n) && !m.Known(recon.Apex(n)) { // the name's own server would see it
				not = append(not, n)
				continue
			}
		case source == "ports" && k == "range" && !m.Holds(strings.Split(n, "/")[0]):
			return "", "", n + " is not known to be theirs: in a cloud or at a hoster it holds strangers. Ask about their hosts, or a range that ranges showed for a confirmed network"
		case source == "ports" && (k == "ip" || k == "range"):
		default:
			return "", "", fmt.Sprintf("%s takes %s, not %q", source, map[string]string{"dns": "host names", "ports": "addresses, a range or host names"}[source], w)
		}
		if slices.Contains(qs, n) || slices.Contains(late, n) {
			continue
		}
		if len(qs) == most {
			late = append(late, n)
		} else {
			qs = append(qs, n)
		}
	}
	if len(not) > 0 {
		left = "not asked, because they are not in the map and not under a domain in it: " + cut(strings.Join(not, " "), 300) + ". Look up certs of the domain first, which tells whether it exists"
	}
	if len(qs) == 0 {
		return "", "", cmp.Or(left, fmt.Sprintf("give 1 to %d of them", most))
	}
	if len(late) > 0 {
		left = strings.TrimPrefix(left+fmt.Sprintf("; one lookup takes %d, so ask again about: ", most)+strings.Join(late, " "), "; ")
	}
	return strings.Join(qs, " "), left, ""
}

var insideName = regexp.MustCompile(`(?i)(^|\.)(local|localhost|internal|intranet|lan|home|corp|localdomain|htb|thm|home\.arpa|in-addr\.arpa|ip6\.arpa|onion)$`)

func public(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsValid() && a.IsGlobalUnicast() && !a.IsPrivate() && !netip.MustParsePrefix("100.64.0.0/10").Contains(a)
}

var reconSlots = make(chan struct{}, 6) // requests to the services at once, over all lookups

// ask fetches one address of a public service. base: a stand-in for all of them, in tests and benchmarks.
func (t *Tools) ask(ctx context.Context, method, rawURL, body string, headers ...string) ([]byte, int, error) {
	if b := t.Extra.ReconBase; b != "" {
		rawURL = strings.TrimSuffix(b, "/") + "/" + strings.TrimPrefix(rawURL, "https://")
	}
	select {
	case reconSlots <- struct{}{}:
		defer func() { <-reconSlots }()
	case <-ctx.Done():
		return nil, 0, ctx.Err()
	}
	c := &http.Client{Timeout: 45 * time.Second, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) > 3 || r.URL.Host != via[0].URL.Host && (via[0].URL.Host != "rdap.org" || r.URL.Scheme != "https") { // a login or a token header goes nowhere else; rdap.org only names the registry
			return http.ErrUseLastResponse
		}
		return nil
	}}
	for try := 0; ; try++ {
		req, err := http.NewRequestWithContext(ctx, method, rawURL, strings.NewReader(body))
		if err != nil {
			return nil, 0, err
		}
		req.Header.Set("User-Agent", "osm-recon")
		for i := 0; i+1 < len(headers); i += 2 {
			req.Header.Set(headers[i], headers[i+1])
		}
		r, err := c.Do(req)
		if err != nil {
			var u *url.Error
			if errors.As(err, &u) {
				err = u.Err
			}
			return nil, 0, err
		}
		b, err := io.ReadAll(io.LimitReader(r.Body, 30<<20))
		r.Body.Close()
		if (r.StatusCode == 429 || r.StatusCode >= 500) && try == 0 {
			select {
			case <-time.After(2 * time.Second):
				continue
			case <-ctx.Done():
				return nil, 0, ctx.Err()
			}
		}
		return b, r.StatusCode, err
	}
}

func (t *Tools) askJSON(ctx context.Context, into any, method, rawURL, body string, headers ...string) error {
	b, code, err := t.ask(ctx, method, rawURL, body, headers...)
	if err != nil {
		return err
	}
	if code != 200 {
		return fmt.Errorf("HTTP %d", code)
	}
	if json.Unmarshal(b, into) != nil {
		return errors.New("no JSON in the answer")
	}
	return nil
}

func failed(service string, err error) answer {
	return answer{status: "failed", text: service + " did not answer (" + cut(err.Error(), 120) + "): this says nothing about the target"}
}

type caidaAS struct {
	ASN  string `json:"asn"`
	Name string `json:"asnName"`
	Org  struct {
		Name    string `json:"orgName"`
		Members struct {
			ASNs struct {
				Edges []struct{ Node caidaAS }
			} `json:"asns"`
		} `json:"members"`
	} `json:"organization"`
}

func (t *Tools) caida(ctx context.Context, into any, query string) error {
	b, _ := json.Marshal(map[string]string{"query": query})
	return t.askJSON(ctx, into, "POST", "https://api.asrank.caida.org/v2/graphql", string(b), "Content-Type", "application/json")
}

// srcASN: the networks registered under a name (Jason: bgp.he.net; CAIDA's register can be read by a program), or the network of an address.
func (t *Tools) srcASN(ctx context.Context, m *recon.Map, q string) answer {
	var a answer
	if _, kind := recon.Normal(q); kind == "ip" {
		as, holder, prefix, err := t.network(ctx, q)
		if err != nil {
			return failed("RIPEstat", err)
		}
		if as == "" {
			return answer{status: "empty", text: q + " is in no announced network"}
		}
		return answer{status: "ok", text: fmt.Sprintf("%s is in %s, %s (%s)", q, prefix, as, holder),
			facts: []recon.Fact{{To: q, Kind: "ip"}, {From: q, Rel: "in network", To: as, Kind: "asn", Note: holder}}}
	}
	var r struct {
		Data struct {
			ASNs struct {
				Total int `json:"totalCount"`
				Edges []struct{ Node caidaAS }
			}
			Orgs struct {
				Edges []struct {
					Node struct {
						Name    string `json:"orgName"`
						Members struct {
							ASNs struct{ Edges []struct{ Node caidaAS } }
						}
					}
				}
			} `json:"organizations"`
		}
	}
	name, _ := json.Marshal(q)
	if err := t.caida(ctx, &r, `{ asns(name:`+string(name)+`, first:60){ totalCount edges{ node{ asn asnName organization{ orgName } } } } organizations(name:`+string(name)+`, first:20){ edges{ node{ orgName members{ asns{ edges{ node{ asn asnName } } } } } } } }`); err != nil {
		return failed("CAIDA AS Rank", err)
	}
	seen, other := map[string]bool{}, 0
	var lines []string
	put := func(as, asName, org string) {
		if holder := strings.TrimSpace(asName + " " + org); seen[as] {
		} else if seen[as] = true; !recon.Alike(holder, q) {
			other++ // the search finds "ripe" in "Stripe"
		} else if len(lines) < 25 {
			lines = append(lines, "AS"+as+" "+holder)
			a.facts = append(a.facts, recon.Fact{From: m.Target, Rel: "name matches", To: "AS" + as, Kind: "asn", Note: holder})
		}
	}
	for _, o := range r.Data.Orgs.Edges {
		for _, e := range o.Node.Members.ASNs.Edges {
			put(e.Node.ASN, e.Node.Name, o.Node.Name)
		}
	}
	for _, e := range r.Data.ASNs.Edges {
		put(e.Node.ASN, e.Node.Name, e.Node.Org.Name)
	}
	if len(lines) == 0 {
		return answer{status: "empty", text: fmt.Sprintf("no network is registered under %q. Either all of it is in clouds, or its networks carry another name: dns shows in whose network the mail server is, and that holder's name is the next search", q)}
	}
	a.status, a.text = "ok", fmt.Sprintf("Networks whose name matches %q (a match is no proof):\n%s", q, strings.Join(lines, "\n"))
	if other > 0 {
		a.text += fmt.Sprintf("\n(%d more only hold the letters inside another word)", other)
	}
	return a
}

// srcRelated: the other networks of the same organisation (Jason: asrank.caida.org, T-Mobile and Clearwire).
func (t *Tools) srcRelated(ctx context.Context, m *recon.Map, q string) answer {
	var r struct{ Data struct{ ASN *caidaAS } }
	if err := t.caida(ctx, &r, `{ asn(asn:"`+strings.TrimPrefix(q, "AS")+`"){ asn asnName organization{ orgName members{ asns{ edges{ node{ asn asnName } } } } } } }`); err != nil {
		return failed("CAIDA AS Rank", err)
	}
	if r.Data.ASN == nil {
		return answer{status: "empty", text: q + " is not in CAIDA's data"}
	}
	org := r.Data.ASN.Org.Name
	a := answer{status: "ok", text: q + " " + r.Data.ASN.Name + " belongs to " + cmp.Or(org, "an unnamed organisation"),
		facts: []recon.Fact{{To: q, Kind: "asn", Note: strings.TrimSpace(r.Data.ASN.Name + " " + org)}}}
	n := 0
	for _, e := range r.Data.ASN.Org.Members.ASNs.Edges {
		if as := "AS" + e.Node.ASN; as != q {
			n++
			a.text += "\n" + as + " " + e.Node.Name
			a.facts = append(a.facts, recon.Fact{From: q, Rel: "same organisation as", To: as, Kind: "asn", Note: strings.TrimSpace(e.Node.Name + " " + org)})
		}
	}
	if n == 0 {
		a.text += ", which has no other network"
	}
	return a
}

func (t *Tools) srcRanges(ctx context.Context, m *recon.Map, q string) answer {
	var r struct {
		Data struct{ Prefixes []struct{ Prefix string } }
	}
	if err := t.askJSON(ctx, &r, "GET", "https://stat.ripe.net/data/announced-prefixes/data.json?resource="+q, ""); err != nil {
		return failed("RIPEstat", err)
	}
	var ps []netip.Prefix
	for _, x := range r.Data.Prefixes {
		if p, err := netip.ParsePrefix(x.Prefix); err == nil {
			ps = append(ps, p)
		}
	}
	slices.SortFunc(ps, func(x, y netip.Prefix) int { // larger ones first, IPv4 before IPv6
		return cmp.Or(x.Addr().BitLen()-y.Addr().BitLen(), x.Bits()-y.Bits(), x.Addr().Compare(y.Addr()))
	})
	var top []netip.Prefix
	for _, p := range ps {
		if !slices.ContainsFunc(top, func(o netip.Prefix) bool { return o.Contains(p.Addr()) }) {
			top = append(top, p)
		}
	}
	if len(top) == 0 {
		return answer{status: "empty", text: q + " announces nothing now"}
	}
	a := answer{status: "ok", text: fmt.Sprintf("%s announces %d ranges:", q, len(top)), facts: []recon.Fact{{To: q, Kind: "asn"}}}
	for i, p := range top {
		if i < 60 {
			a.text += " " + p.String()
			a.facts = append(a.facts, recon.Fact{From: q, Rel: "announces", To: p.String(), Kind: "range"})
		}
	}
	return a
}

// network: who announces an address.
// RIPEstat can take 20 s, and a target's names sit in few networks: what it said holds for the whole prefix.
func (t *Tools) network(ctx context.Context, ip string) (as, holder, prefix string, err error) {
	x := t.Extra
	x.netMu.Lock()
	for p, n := range x.nets {
		if a, err := netip.ParseAddr(ip); err == nil && p.Contains(a) {
			x.netMu.Unlock()
			return n[0], n[1], p.String(), nil
		}
	}
	x.netMu.Unlock()
	var r struct {
		Data struct {
			Resource string
			ASNs     []struct {
				ASN    int
				Holder string
			}
		}
	}
	if err := t.askJSON(ctx, &r, "GET", "https://stat.ripe.net/data/prefix-overview/data.json?resource="+ip, ""); err != nil {
		return "", "", "", err
	}
	if len(r.Data.ASNs) == 0 {
		return "", "", "", nil
	}
	as, holder, prefix = "AS"+strconv.Itoa(r.Data.ASNs[0].ASN), r.Data.ASNs[0].Holder, r.Data.Resource
	if p, err := netip.ParsePrefix(prefix); err == nil {
		x.netMu.Lock()
		if x.nets == nil {
			x.nets = map[netip.Prefix][2]string{}
		}
		x.nets[p] = [2]string{as, holder}
		x.netMu.Unlock()
	}
	return as, holder, prefix, nil
}

type rr struct {
	Name string
	Type int
	Data string
}

var rrTypes = map[string]int{"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16, "AAAA": 28}

func (t *Tools) doh(ctx context.Context, name, typ string) (rs []rr, exists bool, err error) {
	var r struct {
		Status int
		Answer []rr
	}
	if err := t.askJSON(ctx, &r, "GET", "https://cloudflare-dns.com/dns-query?name="+url.QueryEscape(name)+"&type="+typ, "", "Accept", "application/dns-json"); err != nil {
		return nil, false, err
	}
	if r.Status != 0 && r.Status != 3 {
		return nil, false, fmt.Errorf("DNS error %d: its name server is broken or refuses", r.Status)
	}
	for i := range r.Answer {
		if r.Answer[i].Type != rrTypes["TXT"] {
			r.Answer[i].Data = strings.ToLower(strings.TrimSuffix(r.Answer[i].Data, "."))
		}
	}
	return r.Answer, r.Status == 0, nil
}

func ofType(rs []rr, typ string) (out []string) {
	for _, r := range rs {
		if r.Type == rrTypes[typ] {
			out = append(out, r.Data)
		}
	}
	return out
}

// addresses of a name, and the names it stands for.
func (t *Tools) addresses(ctx context.Context, name string) (ips, alias []string, exists bool, err error) {
	rs, exists, err := t.doh(ctx, name, "A")
	if err != nil {
		return nil, nil, false, err
	}
	ips, alias = ofType(rs, "A"), ofType(rs, "CNAME")
	if len(ips) == 0 && exists {
		if rs, _, err := t.doh(ctx, name, "AAAA"); err == nil {
			ips = ofType(rs, "AAAA")
		}
	}
	return ips, alias, exists, nil
}

// srcDNS: addresses and their networks of host names; of a domain every record (Jason: dnschecker.org, state.gov's mail server).
func (t *Tools) srcDNS(ctx context.Context, m *recon.Map, q string) answer {
	names := strings.Fields(q)
	type found struct {
		ips, alias []string
		exists     bool
		err        error
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	got, wild := map[string]found{}, map[string][]string{}
	look := func(n string) {
		mu.Lock()
		if _, ok := got[n]; ok {
			mu.Unlock()
			return
		}
		got[n] = found{}
		mu.Unlock()
		wg.Add(1)
		go func() {
			defer wg.Done()
			var f found
			f.ips, f.alias, f.exists, f.err = t.addresses(ctx, n)
			mu.Lock()
			got[n] = f
			mu.Unlock()
		}()
	}
	var b [6]byte
	rand.Read(b[:])
	odd := "osm-" + hex.EncodeToString(b[:])
	for _, n := range names {
		look(n)
		if recon.Apex(n) != n {
			_, zone, _ := strings.Cut(n, ".")
			wild[zone] = nil
		}
	}
	zones := sortedNames(wild)
	for _, z := range zones { // a zone that answers for every name proves nothing about one
		look(odd + "." + z)
	}
	wg.Wait()
	for _, z := range zones {
		wild[z] = got[odd+"."+z].ips
	}

	var a answer
	var lines []string
	records := map[string]string{}
	for _, n := range names {
		if recon.Apex(n) != n {
			continue
		}
		var parts []string
		for _, typ := range []string{"MX", "NS", "TXT"} {
			rs, _, err := t.doh(ctx, n, typ)
			if err != nil {
				parts = append(parts, typ+": no answer")
				continue
			}
			for _, d := range ofType(rs, typ) {
				switch typ {
				case "MX":
					if f := strings.Fields(d); len(f) == 2 {
						d = f[1]
						a.name(m, n, "mail server", d, "")
						look(d)
					}
				case "NS":
					a.name(m, n, "name server", d, "")
				case "TXT":
					if strings.Contains(d, "v=spf1") {
						for _, x := range recon.Names(d) {
							a.name(m, n, "mail sender", x, "")
						}
					}
				}
				if len(parts) < 25 {
					parts = append(parts, typ+" "+cut(d, 160))
				}
			}
		}
		wg.Wait()
		records[n] = strings.Join(parts, "\n  ")
	}

	nets := map[string][3]string{} // address -> AS, holder, prefix
	for n, f := range got {
		if !strings.HasPrefix(n, odd) {
			for _, ip := range f.ips[:min(len(f.ips), 4)] {
				nets[ip] = [3]string{}
			}
		}
	}
	for _, ip := range sortedNames(nets) { // a copy: the answers are written in meanwhile
		if x, err := netip.ParseAddr(ip); err != nil || !public(x) {
			continue
		}
		wg.Add(1)
		go func(ip string) {
			defer wg.Done()
			as, holder, prefix, err := t.network(ctx, ip)
			if err == nil {
				mu.Lock()
				nets[ip] = [3]string{as, holder, prefix}
				mu.Unlock()
			}
		}(ip)
	}
	wg.Wait()

	down := 0
	line := func(n string, f found) string {
		s := n + ":"
		if len(f.alias) > 0 {
			s += " alias of " + strings.Join(f.alias, " -> ")
		}
		for i, ip := range f.ips {
			if i == 4 {
				s += fmt.Sprintf(" and %d more", len(f.ips)-i)
				break
			}
			s += " " + ip
			if x, err := netip.ParseAddr(ip); err == nil && !public(x) {
				s += " (private)"
				a.facts = append(a.facts, recon.Fact{To: n, Kind: kindOf(n), Note: "private address " + ip + ": an internal name in public DNS"})
				continue
			}
			nw := nets[ip]
			a.facts = append(a.facts, recon.Fact{From: n, Rel: "address", To: ip, Kind: "ip"})
			if nw[0] != "" {
				s += " (" + nw[0] + " " + cut(nw[1], 50) + ")"
				a.facts = append(a.facts, recon.Fact{From: ip, Rel: "in network", To: nw[0], Kind: "asn", Note: nw[1]})
			}
		}
		return s
	}
	asked, alike := map[string]bool{}, map[string][]string{}
	for _, n := range names {
		f := got[n]
		asked[n] = true
		switch {
		case f.err != nil:
			down++
			lines = append(lines, n+": no answer ("+cut(f.err.Error(), 80)+")")
			continue
		case !f.exists && len(f.alias) > 0:
			lines = append(lines, n+": alias of "+strings.Join(f.alias, " -> ")+", which does not exist: whoever can register that takes the name over")
			a.facts = append(a.facts, recon.Fact{To: n, Kind: kindOf(n), Note: "alias of " + f.alias[len(f.alias)-1] + ", which does not exist"})
		case len(f.ips) == 0 && records[n] == "":
			lines = append(lines, n+": no address")
			continue
		default:
			_, zone, _ := strings.Cut(n, ".")
			if w := wild[zone]; len(w) > 0 && sameSet(w, f.ips) {
				alike[zone] = append(alike[zone], n)
				if _, ok := m.Get(n); ok { // a guess doesn't become an asset
					a.facts = append(a.facts, recon.Fact{To: n, Kind: kindOf(n), Note: recon.Wildcard})
				}
				a.status = cmp.Or(a.status, "empty")
				continue
			}
			lines = append(lines, line(n, f))
			for _, x := range f.alias {
				a.name(m, n, "alias of", x, "")
			}
			if i := slices.IndexFunc(f.alias, recon.MailService); i >= 0 {
				a.facts = append(a.facts, recon.Fact{To: n, Kind: kindOf(n), Note: "alias of " + f.alias[i] + ", a mail service"})
			}
			if len(f.ips) > 0 {
				a.resolved = append(a.resolved, n)
			}
		}
		if records[n] != "" {
			lines = append(lines, "  "+records[n])
		}
		a.facts = append(a.facts, recon.Fact{To: n, Kind: kindOf(n)})
		a.status = "ok"
	}
	for _, z := range sortedNames(alike) {
		lines = append(lines, strings.Join(alike[z], " ")+": same as any name under "+z+" (a wildcard), so DNS doesn't show whether they exist. For those in scope recon_probe can")
	}
	for _, n := range sortedNames(got) { // the mail servers
		if f := got[n]; !asked[n] && !strings.HasPrefix(n, odd) && len(f.ips) > 0 {
			lines = append(lines, "mail server "+line(n, f))
		}
	}
	a.text = strings.Join(lines, "\n")
	if a.status == "" {
		a.status = "empty"
	}
	if down == len(names) {
		a.status = "failed"
	}
	return a
}

func kindOf(n string) string { _, k := recon.Normal(n); return k }

func sameSet(a, b []string) bool {
	return len(b) > 0 && !slices.ContainsFunc(b, func(x string) bool { return !slices.Contains(a, x) })
}

// srcCerts: names in certificate transparency logs (Jason: Gungnir), of a domain, or by the organisation in the certificate (Jason: the O field).
func (t *Tools) srcCerts(ctx context.Context, m *recon.Map, q string) answer {
	type cert struct {
		Names string   `json:"name_value"`
		CN    string   `json:"common_name"`
		DNS   []string `json:"dns_names"`
		End   string   `json:"not_after"`
	}
	var cs []cert
	service, part := "crt.sh", ""
	_, kind := recon.Normal(q)
	if kind == "" {
		if err := t.askJSON(ctx, &cs, "GET", "https://crt.sh/?O="+url.QueryEscape(q)+"&output=json", ""); err != nil {
			return failed(service, err)
		}
	} else if err := t.askJSON(ctx, &cs, "GET", "https://crt.sh/?q="+q+"&output=json", ""); err != nil {
		service, part = "Cert Spotter", "\n(crt.sh did not answer; Cert Spotter gives only its first page, so there may be more)"
		if err2 := t.askJSON(ctx, &cs, "GET", "https://api.certspotter.com/v1/issuances?domain="+q+"&include_subdomains=true&expand=dns_names", ""); err2 != nil {
			return failed("crt.sh ("+cut(err.Error(), 60)+") and Cert Spotter", err2)
		}
	}
	last := map[string]string{} // name -> end of its newest certificate
	beside := map[string]bool{}
	for _, c := range cs {
		ns := append(strings.Fields(c.Names), c.DNS...)
		apexes := map[string]bool{}
		for _, n := range append(ns, c.CN) {
			n, k := recon.Normal(n)
			if k != "host" && k != "domain" {
				continue
			}
			apexes[recon.Apex(n)] = true
			if kind == "" || recon.Apex(n) == q {
				last[n] = max(last[n], c.End[:min(len(c.End), 10)])
			}
		}
		if len(apexes) <= 10 { // more is a hoster's certificate for its customers
			for x := range apexes {
				if x != q && kind != "" {
					beside[x] = true
				}
			}
		}
	}
	if len(last) == 0 {
		return answer{status: "empty", text: service + " has no certificate for " + q + part}
	}
	a := answer{status: "ok"}
	if kind == "" {
		doms := map[string]int{}
		for n := range last {
			doms[recon.Apex(n)]++
		}
		a.text = fmt.Sprintf("Certificates that name %q as their organisation are for:", q)
		for i, x := range sortedNames(doms) {
			if i < 60 {
				a.text += fmt.Sprintf(" %s (%d names)", x, doms[x])
				a.name(m, m.Target, "organisation in the certificate of", x, "")
			}
		}
		return a
	}
	a.facts = []recon.Fact{{To: q, Kind: "domain"}}
	old, now := 0, time.Now().Format("2006-01-02")
	var show []string
	for _, n := range sortedNames(last) {
		note := ""
		if last[n] != "" && last[n] < now {
			note = recon.Ended + last[n]
			old++
		}
		if n != q {
			show = append(show, n)
			a.facts = append(a.facts, recon.Fact{From: q, Rel: "certificate names", To: n, Kind: kindOf(n), Note: note})
		}
	}
	a.text = fmt.Sprintf("%s: %d certificates for %s name %d hosts, %d of them only on certificates that ran out.\n%s", service, len(cs), q, len(show), old, strings.Join(show, " "))
	if len(beside) > 0 {
		a.text += "\nOther domains on the same certificates: " + strings.Join(sortedNames(beside), " ")
		for _, x := range sortedNames(beside) {
			a.name(m, q, "shares a certificate with", x, "")
		}
	}
	a.text += part
	return a
}

// nameTools list a domain's subdomains from their own sources. None of them opens a connection to the target; bbot and amass
// also resolve what they find, through public resolvers. bbot's certificate modules stay out: certs asks those logs.
var nameTools = []struct {
	name string
	args func(domain, dir string) []string
}{
	{"subfinder", func(d, _ string) []string {
		return []string{"-d", d, "-silent", "-duc", "-timeout", "15", "-max-time", "2"}
	}},
	{"bbot", func(d, dir string) []string {
		return []string{"-t", d, "-p", "subdomain-enum", "-rf", "passive", "-ef", "slow", "-em", "crt", "crt_db", "certspotter", "--no-deps", "-y",
			"-c", "dns.minimal=true", "--brief", "--event-types", "DNS_NAME", "DNS_NAME_UNRESOLVED", "-o", dir}
	}},
	{"amass", func(d, dir string) []string {
		return []string{"enum", "-d", d, "-timeout", "1", "-nocolor", "-dir", dir}
	}},
}

const nameWait = 90 * time.Second // for one of them; what it found by then counts

var nameSlots = make(chan struct{}, 6) // two domains at a time: bbot alone starts several processes

// listNames runs one of nameTools. What it prints besides names stays here: its errors may hold the user's keys.
func listNames(ctx context.Context, tool string, args func(domain, dir string) []string, domain string) ([]string, error) {
	if _, err := exec.LookPath(tool); err != nil {
		return nil, exec.ErrNotFound
	}
	select {
	case nameSlots <- struct{}{}:
		defer func() { <-nameSlots }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	dir, err := os.MkdirTemp("", "osm-names-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	ctx, cancel := context.WithTimeout(ctx, nameWait)
	defer cancel()
	cmd := exec.CommandContext(ctx, tool, args(domain, dir)...)
	cmd.Dir = dir
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGINT) } // bbot then still prints what it has
	cmd.WaitDelay = 15 * time.Second
	var out Capped
	cmd.Stdout = &out
	err = cmd.Run()
	if cmd.Process != nil {
		syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) // its helpers
	}
	found := map[string]bool{}
	for _, l := range strings.Split(out.String(), "\n") {
		for _, n := range recon.Names(l) {
			if n, k := recon.Normal(n); k == "host" && recon.Apex(n) == domain {
				found[n] = true
			}
		}
	}
	if len(found) > 0 || ctx.Err() == context.DeadlineExceeded { // it had its time
		err = nil
	}
	return sortedNames(found), err
}

var errSkipped = errors.New("not asked")

// srcSubdomains asks every tool of nameTools that is installed, at the same time (Jason runs bbot beside subfinder: each
// has sources the other lacks).
func (t *Tools) srcSubdomains(ctx context.Context, m *recon.Map, q string) answer {
	q, only, _ := strings.Cut(q, " ") // "domain subfinder": that tool alone
	got, errs := make([][]string, len(nameTools)), make([]error, len(nameTools))
	var wg sync.WaitGroup
	for i, x := range nameTools {
		if only != "" && x.name != only {
			errs[i] = errSkipped
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			got[i], errs[i] = listNames(ctx, x.name, x.args, q)
		}()
	}
	wg.Wait()
	by := map[string][]string{}
	var counts, absent, broken []string
	for i, x := range nameTools {
		switch {
		case errors.Is(errs[i], errSkipped):
			continue
		case errors.Is(errs[i], exec.ErrNotFound):
			absent = append(absent, x.name)
			continue
		case errs[i] != nil:
			broken = append(broken, x.name)
			continue
		}
		for _, n := range got[i] {
			by[n] = append(by[n], x.name)
		}
	}
	for i, x := range nameTools {
		if errs[i] == nil {
			alone := 0
			for _, n := range got[i] {
				if len(by[n]) == 1 {
					alone++
				}
			}
			counts = append(counts, fmt.Sprintf("%s %d (%d only there)", x.name, len(got[i]), alone))
		}
	}
	missing := ""
	if len(absent) > 0 {
		missing += "\n(not installed, so names are missing: " + strings.Join(absent, ", ") + ". The user can install them with /install-tools)"
	}
	if len(broken) > 0 {
		missing += "\n(did not run through: " + strings.Join(broken, ", ") + ")"
	}
	if ks := subfinderLacks(); len(ks) > 0 {
		missing += "\n(subfinder has no key for " + strings.Join(ks, ", ") + ", so names are missing. The user can add free ones)"
	}
	if len(counts) == 0 {
		return answer{status: "failed", text: "no tool for this ran. certs covers a part of it" + missing}
	}
	if len(by) == 0 {
		return answer{status: "empty", text: strings.Join(counts, ", ") + ": no subdomain of " + q + missing}
	}
	names := m.Rank(sortedNames(by)) // the map takes the first ones
	a := answer{status: "ok", text: fmt.Sprintf("%d subdomains of %s: %s%s\n%s", len(by), q, strings.Join(counts, ", "), missing, strings.Join(names, " ")),
		facts: []recon.Fact{{To: q, Kind: "domain"}}}
	for _, n := range names {
		a.facts = append(a.facts, recon.Fact{From: q, Rel: "subdomain", To: n, Kind: "host"})
	}
	return a
}

// subfinderLacks: which of the three keys Jason calls most worth it are not set. Only names leave this function.
func subfinderLacks() (out []string) {
	dir, _ := os.UserConfigDir()
	b, err := os.ReadFile(filepath.Join(dir, "subfinder", "provider-config.yaml"))
	if err != nil {
		return nil
	}
	for _, k := range []string{"chaos", "github", "shodan"} {
		if regexp.MustCompile(`(?m)^` + k + `:\s*(\[\s*\])?\s*(\n[^\s-]|\z)`).Match(b) {
			out = append(out, k)
		}
	}
	return out
}

// srcPorts: what Shodan's own scans saw (Jason: smap), so the target sees nothing.
func (t *Tools) srcPorts(ctx context.Context, m *recon.Map, q string) answer {
	var ips, notes []string
	of := map[string]string{} // address -> the host asked about
	for _, w := range strings.Fields(q) {
		if p, err := netip.ParsePrefix(w); err == nil {
			n := 0
			for x := p.Addr(); p.Contains(x) && n < portsMost; x, n = x.Next(), n+1 {
				ips = append(ips, x.String())
			}
			if size := p.Addr().BitLen() - p.Bits(); size > 6 {
				notes = append(notes, fmt.Sprintf("only the first %d addresses of %s were looked up: ask for further parts, such as %s/26", portsMost, w, ips[len(ips)-1]))
			}
		} else if _, err := netip.ParseAddr(w); err == nil {
			ips = append(ips, w)
		} else {
			as := m.Linked(w, "address", false)
			if len(as) == 0 {
				notes = append(notes, w+" has no known address: look up its dns first")
			}
			for _, ip := range as {
				ips, of[ip] = append(ips, ip), w
			}
		}
	}
	if len(ips) == 0 {
		return answer{status: "failed", text: strings.Join(notes, "\n")}
	}
	ips = ips[:min(len(ips), portsMost)]
	type seen struct {
		Ports                 []int
		Hostnames, CPEs, Tags []string
		Vulns                 []string
		err                   error
		none                  bool
	}
	got := make([]seen, len(ips))
	var wg sync.WaitGroup
	for i, ip := range ips {
		wg.Add(1)
		go func(i int, ip string) {
			defer wg.Done()
			b, code, err := t.ask(ctx, "GET", "https://internetdb.shodan.io/"+ip, "")
			switch {
			case err != nil:
				got[i].err = err
			case code == 404:
				got[i].none = true
			case code != 200:
				got[i].err = fmt.Errorf("HTTP %d", code)
			default:
				got[i].err = json.Unmarshal(b, &got[i])
			}
		}(i, ip)
	}
	wg.Wait()
	var a answer
	var lines []string
	none, bad := 0, 0
	for i, ip := range ips {
		g := got[i]
		if g.err != nil {
			bad++
			continue
		}
		if g.none || len(g.Ports) == 0 {
			none++
			continue
		}
		ports := strings.Trim(strings.ReplaceAll(fmt.Sprint(g.Ports), " ", ", "), "[]")
		l := ip
		if h := of[ip]; h != "" {
			l += " (" + h + ")"
		}
		l += ": ports " + ports
		if len(g.CPEs) > 0 {
			l += "; " + strings.Join(g.CPEs[:min(len(g.CPEs), 6)], " ")
		}
		if len(g.Vulns) > 0 {
			l += fmt.Sprintf("; %d CVEs by version alone, unchecked", len(g.Vulns))
		}
		if len(g.Hostnames) > 0 {
			l += "; names " + strings.Join(g.Hostnames[:min(len(g.Hostnames), 6)], " ")
		}
		lines = append(lines, l)
		a.facts = append(a.facts, recon.Fact{To: ip, Kind: "ip", Note: recon.ShodanPorts + ports})
		if h := of[ip]; h != "" {
			a.facts = append(a.facts, recon.Fact{To: h, Kind: kindOf(h), Note: recon.ShodanPorts + ports})
		}
		for _, n := range g.Hostnames { // at a hoster other names on the address are strangers
			if m.Ours(strings.ToLower(n)) || m.Holds(ip) {
				a.name(m, ip, "reverse name", n, "")
			}
		}
	}
	if none > 0 {
		lines = append(lines, fmt.Sprintf("%d addresses: Shodan knows nothing, which does not mean nothing runs there", none))
	}
	if bad > 0 {
		lines = append(lines, fmt.Sprintf("%d addresses: Shodan did not answer", bad))
	}
	a.status = "ok"
	if len(a.facts) == 0 {
		a.status = map[bool]string{true: "failed", false: "empty"}[bad == len(ips)]
	}
	a.text = strings.Join(append(lines, notes...), "\n")
	return a
}

var tenantRE = regexp.MustCompile(`/([0-9a-f]{8}-[0-9a-f-]{27})/`)

// srcTenant: the Microsoft tenant of a domain. Two domains in one tenant belong together. (Jason lists a tenant's
// domains with CheckMDI; Microsoft has stopped answering that.)
func (t *Tools) srcTenant(ctx context.Context, m *recon.Map, q string) answer {
	var c struct {
		Issuer string
		Error  string
	}
	b, code, err := t.ask(ctx, "GET", "https://login.microsoftonline.com/"+q+"/.well-known/openid-configuration", "")
	if err == nil && json.Unmarshal(b, &c) != nil {
		err = fmt.Errorf("HTTP %d", code)
	}
	if err != nil {
		return failed("Microsoft", err)
	}
	id := tenantRE.FindStringSubmatch(c.Issuer)
	if id == nil {
		if c.Error == "" {
			return failed("Microsoft", fmt.Errorf("HTTP %d", code))
		}
		return answer{status: "empty", text: q + " has no Microsoft tenant"}
	}
	var r struct{ FederationBrandName string }
	t.askJSON(ctx, &r, "GET", "https://login.microsoftonline.com/getuserrealm.srf?login=a@"+q+"&json=1", "") // only a nicer name
	a := answer{status: "ok", text: fmt.Sprintf("%s is in Microsoft tenant %s", q, id[1]), facts: []recon.Fact{{To: q, Kind: "domain"}, {From: q, Rel: "tenant", To: id[1], Kind: "tenant", Note: r.FederationBrandName}}}
	if r.FederationBrandName != "" {
		a.text += fmt.Sprintf(", which calls itself %q", r.FederationBrandName)
	}
	for _, d := range m.Linked(id[1], "tenant", true) {
		if d != q {
			a.text += "\nsame tenant as " + d
		}
	}
	for _, d := range m.Tenanted() {
		if d[0] != q && d[1] != id[1] {
			a.text += "\nnot the tenant of " + d[0] + ": this speaks against one owner, though a bought company may keep its own"
			break
		}
	}
	return a
}

var leakRE = regexp.MustCompile(`(?i)(^|/)(\.env[^/]*|\.npmrc|\.htpasswd|\.git-credentials|\.pypirc|\.netrc|id_[rd]sa|id_ed25519|[^/]*\.(pem|key|p12|pfx|jks|ovpn|kdbx|tfstate)|credentials|secrets?\.[a-z]+|wp-config\.php)$`)

// srcGitHub: who else writes about a domain (Jason: developers' own repos, not the company's). What a file holds stays
// there: only its path and the host names in it come back, never a key.
func (t *Tools) srcGitHub(ctx context.Context, m *recon.Map, q string) answer {
	repo := ""
	term := q
	if repoRE.MatchString(q) {
		repo, term = q, m.Target
		for _, d := range m.Linked(q, "mentions", false) {
			if m.Ours(d) {
				term = d
			}
		}
	}
	token := cmp.Or(os.Getenv("GITHUB_TOKEN"), os.Getenv("GH_TOKEN"))
	if token == "" {
		l := "https://github.com/search?type=code&q=" + url.QueryEscape(`"`+term+`"`)
		return answer{status: "failed", text: "GitHub's code search needs a token (GITHUB_TOKEN, no rights needed). Without one the user can open these:\n" +
			l + "\n" + l + "+password\n" + l + "+path%3A.npmrc\n" + l + "+NOT+is%3Afork+jenkins\nThe interesting repos are developers' own, not the company's"}
	}
	hdr := []string{"Authorization", "Bearer " + token, "Accept", "application/vnd.github.text-match+json"}
	query := `"` + term + `"`
	if repo != "" {
		query += " repo:" + repo
	}
	var r struct {
		Total int `json:"total_count"`
		Items []struct {
			Path string
			URL  string `json:"url"`
			Repo struct {
				Full  string `json:"full_name"`
				Fork  bool
				Owner struct{ Type string }
			} `json:"repository"`
			Matches []struct{ Fragment string } `json:"text_matches"`
		}
	}
	if err := t.askJSON(ctx, &r, "GET", "https://api.github.com/search/code?per_page=50&q="+url.QueryEscape(query), "", hdr...); err != nil {
		return failed("GitHub", err)
	}
	if len(r.Items) == 0 {
		return answer{status: "empty", text: "no public code on GitHub names " + term}
	}
	a := answer{status: "ok"}
	var lines []string
	others := map[string]bool{}
	for i, it := range r.Items {
		who := map[bool]string{true: "personal", false: "company"}[it.Repo.Owner.Type == "User"]
		text := ""
		for _, x := range it.Matches {
			text += x.Fragment + "\n"
		}
		if repo != "" && i < 3 && strings.HasPrefix(it.URL, "https://api.github.com/repos/") { // the whole file names more
			if b, code, err := t.ask(ctx, "GET", it.URL, "", "Authorization", "Bearer "+token, "Accept", "application/vnd.github.raw+json"); err == nil && code == 200 {
				text = string(b[:min(len(b), 1<<20)])
			}
		}
		a.facts = append(a.facts, recon.Fact{To: it.Repo.Full, Kind: "repo", Note: who + " repo"},
			recon.Fact{From: it.Repo.Full, Rel: "mentions", To: term, Kind: kindOf(term)})
		l := it.Repo.Full + " (" + who + ") " + it.Path
		if leakRE.MatchString(it.Path) {
			l += " [a kind of file that holds secrets: the user should look]"
			a.facts = append(a.facts, recon.Fact{To: it.Repo.Full, Kind: "repo", Note: "has " + it.Path})
		}
		var ns []string
		for _, n := range recon.Names(text) {
			x := recon.Apex(n)
			if n == term || recon.Provider(x) || len(ns) >= 40 {
				continue
			}
			if ns = append(ns, n); m.Ours(x) {
				a.name(m, it.Repo.Full, "mentions", n, "")
			} else if (repo != "" || recon.Alike(x, m.Target)) && len(others) < 25 {
				others[x] = true
				a.name(m, it.Repo.Full, "mentions", n, "")
			}
		}
		if len(ns) > 0 {
			l += ": names " + strings.Join(ns, " ")
		}
		if len(lines) < 30 {
			lines = append(lines, l)
		}
	}
	a.text = fmt.Sprintf("%d files name %s:\n%s", r.Total, term, strings.Join(lines, "\n"))
	return a
}
