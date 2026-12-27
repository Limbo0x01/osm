package recon

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The rules: what each discovery opens. "Jason" marks what Jason Haddix teaches (docs/JASON_HADDIX_RECON_METHODOLOGY.md),
// "osm" what we added. Scores only order the leads; the model may take another one.

// whose starts every lead that asks whether an asset is the target's.
const whose = "is it theirs? "

// follow opens what a confirmed asset leads to.
func (m *Map) follow(a *Asset) {
	other := 0
	name := a.Name
	if a.Kind == "asn" {
		name = first(a.Notes)
	}
	if a.Kind != "org" && a.Own == Yes && !Alike(name, m.Target) { // Jason: Clearwire, SolarCity: a bought company is looked after least
		other = 10
	}
	add := func(do, why string, score int) { m.lead(Lead{Do: do, About: a.Name, Why: why, Score: score + other}) }
	switch a.Kind {
	case "org":
		add("asn", "its networks by name: the address space it owns", 80)                             // Jason
		add("certs", "domains whose certificates name it as their organisation, clouds included", 70) // Jason: the O field
	case "domain":
		add("certs", "every name it ever had a certificate for", 75)                                        // Jason: certificate logs
		add("subdomains", "each subdomain is usually an asset of its own", 75)                              // Jason
		add("dns", "all records: the mail server often sits in their own network, the site in a cloud", 70) // Jason: state.gov
		add("tenant", "its Microsoft tenant: other domains with the same one are theirs", 55)               // Jason, as it works today
		add("github", "names that stand only in somebody's code, and leaked files", 55)                     // Jason
		add("archive", "old addresses, files and scripts that nothing links to any more", 58)
		label, _, _ := strings.Cut(a.Name, ".")
		m.lead(Lead{Do: "asn", About: label, Why: "networks registered under the name " + label, Score: 65 + other}) // Jason
	case "asn":
		add("ranges", "the address ranges it announces", 75)                                       // Jason
		add("related", "networks of the same organisation: subsidiaries and bought companies", 65) // Jason: T-Mobile, Clearwire
		if h := first(a.Notes); h != "" && !Alike(h, m.Target) {                                   // Jason: Justin.tv became Twitch
			m.lead(Lead{Do: "judge", About: a.Name, Guess: true, Score: 70,
				Why: h + " is an earlier name of the target or a company it bought: find the domain it used (certs on a likely one), and see what still runs there"})
		}
	case "range":
		n := 0
		for _, l := range m.Leads {
			if strings.Contains(l.About, "/") && l.Do == "ports" {
				n++
			}
		}
		if m.InScope != nil && m.InScope(a.Name) {
			add("probe", "in scope: which addresses run a web server, and what do their certificates name?", 65) // Jason: Caduceus on known ranges
		} else if n < 6 { // the rest stay in the map
			add("ports", "what a scan by others already saw there, without touching it", 50) // Jason: smap
		}
	case "host":
		add("dns", "you named it", 85)
	}
}

func first(l []string) string {
	if len(l) == 0 {
		return ""
	}
	return l[0]
}

func (m *Map) own(a *Asset, own, why string) {
	if a.Own == Seed || a.Own == own {
		return
	}
	a.Own, a.Why = own, why
	for _, l := range m.Leads { // the question is answered
		if l.State == "open" && l.About == a.Name && l.Do == "judge" && strings.HasPrefix(l.Why, whose) {
			l.State, l.Result = "yes", why
		}
	}
	if own != Yes {
		return
	}
	m.follow(a)
	if a.Kind == "domain" { // a network may carry this name
		for _, x := range m.Assets {
			if x.Kind == "asn" && x.Own == Maybe {
				m.relate(x)
			}
		}
	}
	for _, l := range m.Links { // what hung on this answer
		if x := m.idx[l.To]; l.From == a.Name && x != nil && x != a && x.Own == Maybe {
			m.relate(x)
		}
	}
	if a.Kind == "domain" { // names of it that came before the verdict
		var hs []*Asset
		for _, h := range m.Assets {
			if h.Kind == "host" && Apex(h.Name) == a.Name {
				hs = append(hs, h)
			}
		}
		m.hostLeads(hs)
	}
}

// theirName: a network's holder is named like the target or a confirmed domain: "NORTHERN-AS Northern Group" and northerngroup.test.
func (m *Map) theirName(holder string) bool {
	if Alike(holder, m.Target) {
		return true
	}
	for _, a := range m.Assets {
		if a.Kind != "domain" || !m.ours(a.Name) {
			continue
		}
		label, _, _ := strings.Cut(a.Name, ".")
		if Alike(holder, a.Name) || slices.ContainsFunc(words(holder), func(w string) bool { return len(w) >= 6 && strings.HasPrefix(label, w) }) {
			return true
		}
	}
	return false
}

// relate decides what a's links say about whose it is.
func (m *Map) relate(a *Asset) {
	switch a.Kind {
	case "tenant": // the same Microsoft tenant is the same organisation
		ds := m.linked(a.Name, "tenant", true)
		i := slices.IndexFunc(ds, m.ours)
		for _, d := range ds {
			if x := m.idx[d]; i >= 0 && x != nil && x.Own == Maybe {
				m.own(x, Yes, "same Microsoft tenant as "+ds[i])
			}
		}
		return
	case "repo": // Jason: not the company's repos, but its developers' own
		if !strings.HasPrefix(first(a.Notes), "personal") {
			return
		}
		n := 0
		for _, l := range m.Leads {
			if l.Do == "github" && strings.Contains(l.About, "/") {
				n++
			}
		}
		if n < 6 {
			m.lead(Lead{Do: "github", About: a.Name, Score: 62, Why: "a file in a personal repo that names them: which of their other domains stand in it?"})
		}
		return
	case "asn", "domain", "range":
	default:
		return
	}
	if a.Own != Maybe {
		return
	}
	var how []string
	for _, l := range m.Links {
		if l.To != a.Name || l.Rel == "tenant" {
			continue
		}
		how = append(how, l.From+" -"+l.Rel+"-> it")
		switch {
		case l.Rel == "same organisation as" && m.ours(l.From), l.Rel == "announces" && m.ours(l.From):
			m.own(a, Yes, l.From+" "+l.Rel+" it")
			return
		case l.Rel == "in network" && !Alike(first(a.Notes), m.Target) && Provider(first(a.Notes)):
			a.Own, a.Why = No, "a provider: everybody's things are there"
			return
		case l.Rel == "in network" && slices.ContainsFunc(m.linked(l.From, "address", true), m.ours) && m.theirName(first(a.Notes)): // it has their name, and they use it
			m.own(a, Yes, "carries their name, and "+l.From+" is in it")
			return
		}
	}
	if a.Kind == "domain" && Provider(a.Name) && !Alike(a.Name, m.Target) {
		a.Own, a.Why = No, "a provider's"
		return
	}
	if a.Kind == "range" { // its network's question
		return
	}
	score := 55
	hint := "tenant, dns and certs on it, and what its site says"
	if a.Kind == "asn" {
		score, hint = 60, "related and ranges on it"
	}
	if slices.ContainsFunc(m.linkedTo(a.Name), func(l Link) bool { return l.Rel == "mentions" }) && len(a.Sources) == 1 {
		score = 72 // Jason: the car maker's Jira was on a domain that only a file on GitHub named
	}
	if !slices.ContainsFunc(m.linkedTo(a.Name), func(l Link) bool { return !slices.Contains(weak, l.Rel) }) {
		score = 45
	}
	name := a.Name
	if h := first(a.Notes); h != "" && a.Kind == "asn" {
		name += " (" + h + ")"
	}
	for _, l := range m.Leads { // asked already: now with more to go on
		if l.About == a.Name && l.Do == "judge" && strings.HasPrefix(l.Why, whose) {
			return
		}
	}
	m.lead(Lead{Do: "judge", About: a.Name, Guess: true, Score: score, Why: whose + name + ": " + strings.Join(how[:min(len(how), 3)], ", ") + ". Check with " + hint})
}

// weak relations: a similar name, or somebody whose service they use.
var weak = []string{"name matches", "name server", "mail sender"}

func (m *Map) linkedTo(name string) (out []Link) {
	for _, l := range m.Links {
		if l.To == name {
			out = append(out, l)
		}
	}
	return out
}

var (
	toolRE = regexp.MustCompile(`(?i)(^|[.-])(jira|confluence|wiki|jenkins|ci|git|gitlab|gitea|svn|backstage|growthbook|sentry|prometheus|xhprof|sonar(qube)?|nexus|artifactory|grafana|kibana|elastic|phpmyadmin|pma|airflow|argocd|vault|rancher|k8s)\d*([.-]|$)`)
	oldRE  = regexp.MustCompile(`(?i)(^|[.-])(old|legacy|backup|bak|archive|deprecated|retired|v1)\d*([.-]|$)`)
	devRE  = regexp.MustCompile(`(?i)(^|[.-])(dev|develop|stage|stg|staging|test|testing|qa|uat|sandbox|preprod|pre|demo|beta|int)\d*([.-]|$)`)
	inRE   = regexp.MustCompile(`(?i)(^|[.-])(internal|intranet|corp)\d*([.-]|$)`)
	ctrlRE = regexp.MustCompile(`(?i)(^|[.-])(admin|adm|manage|mgmt|console|panel|config|configure|cms|api|vpn|remote|rdp|citrix|gateway|gw|fw|firewall|login|sso|portal|partner|vendor)\d*([.-]|$)`)
	dullRE = regexp.MustCompile(`(?i)^(www|cdn|static|assets|img|images|media|autodiscover|autoconfig|lyncdiscover|sip|enterpriseenrollment|enterpriseregistration|mta-sts|_dmarc|links?|email|click|em\d*)\.`)
)

// interest: how much a host's name and history make it worth a look before the others, and why.
func (m *Map) interest(a *Asset) (score int, why string) {
	score = 40
	var ws []string
	put := func(n int, w string) { score, ws = max(score, n), append(ws, w) }
	sub, ok := strings.CutSuffix(a.Name, "."+Apex(a.Name))
	if !ok { // the domain itself
		return score, ""
	}
	switch {
	case toolRE.MatchString(sub): // Jason's best story
		put(78, "a developers' tool by its name")
	case oldRE.MatchString(sub):
		put(78, "old by its name")
	case inRE.MatchString(sub):
		put(76, "internal by its name")
	case devRE.MatchString(sub): // Jason: the item shop's dev server
		put(74, "not production by its name")
	case ctrlRE.MatchString(sub): // Jason: configuration, API, login and remote administration
		put(68, "administration, API or login by its name")
	case dullRE.MatchString(a.Name):
		return 25, ""
	}
	if n := strings.Count(sub, "."); n >= 2 { // Jason: "nested subdomains, but this is interesting"
		score, ws = score+6, append(ws, "deeply nested")
	}
	if len(a.Sources) == 1 && a.Sources[0] != "subdomains" && a.Sources[0] != "run_shell" && m.asked("subdomains", Apex(a.Name)) { // Jason: "I hadn't seen it anywhere else"
		score, ws = score+15, append(ws, "only "+a.Sources[0]+" knows it: the usual lists missed it")
	}
	if slices.ContainsFunc(a.Notes, func(n string) bool { return strings.HasPrefix(n, Ended) }) { // osm: alive, but nobody renews it
		score, ws = score+10, append(ws, "its certificate ran out: perhaps forgotten")
	}
	return min(score, 95), strings.Join(ws, "; ")
}

// Rank puts the names most worth a look first.
func (m *Map) Rank(names []string) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	score := map[string]int{}
	for _, n := range names {
		score[n], _ = m.interest(&Asset{Name: n, Kind: "host"})
	}
	slices.SortStableFunc(names, func(a, b string) int { return score[b] - score[a] })
	return names
}

// Ended starts the note about a certificate that nobody renewed.
const Ended = "last certificate ended "

func (m *Map) asked(do, about string) bool {
	return slices.ContainsFunc(m.Leads, func(l *Lead) bool { return l.Do == do && l.About == about && (l.State == "done" || l.State == "empty") })
}

const (
	batch     = 15 // names in one dns lead
	listScore = 45 // the least such a lead gets
	listWhy   = " are not resolved yet: which are alive, and in whose network?"
	perAnswer = 6 // hosts of one answer that get a lead of their own
)

// hostLeads: new names are looked at first where they are interesting, the rest in lists.
func (m *Map) hostLeads(fresh []*Asset) {
	var hs []*Asset
	apexes := map[string]bool{}
	for _, a := range fresh {
		if a.Kind == "host" && m.ours(a.Name) && a.Own != Seed {
			hs = append(hs, a)
			apexes[Apex(a.Name)] = true
		}
	}
	slices.SortStableFunc(hs, func(x, y *Asset) int { a, _ := m.interest(x); b, _ := m.interest(y); return b - a })
	n, family := 0, map[string]bool{}
	for _, a := range hs {
		f := strings.TrimRight(strings.SplitN(a.Name, ".", 2)[0], "0123456789") // one grafana of twenty
		if s, why := m.interest(a); s > 60 && n < perAnswer && !family[f] && len(m.linked(a.Name, "address", false)) == 0 {
			m.lead(Lead{Do: "dns", About: a.Name, Why: why, Score: s})
			n, family[f] = n+1, true
		}
	}
	for x := range apexes {
		m.nextBatch(x)
		m.patterns(x)
	}
}

// Unresolved: names of a domain that dns was never asked about.
func (m *Map) Unresolved(apex string, most int) (out []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	asked := " "
	for _, s := range m.Steps {
		if strings.HasPrefix(s.Input, "dns ") {
			asked += s.Input + " "
		}
	}
	for _, a := range m.Assets {
		if len(out) < most && a.Kind == "host" && strings.HasSuffix(a.Name, "."+apex) && !strings.Contains(asked, " "+a.Name+" ") {
			out = append(out, a.Name)
		}
	}
	return out
}

// nextBatch: the names of a domain that nobody resolved yet, a list at a time.
func (m *Map) nextBatch(apex string) {
	covered := map[string]bool{}
	for _, l := range m.Leads {
		if l.Do == "dns" {
			for _, h := range strings.Fields(l.About) {
				covered[h] = true
			}
			if l.State == "open" && strings.HasSuffix(l.Why, listWhy) && strings.HasSuffix(l.About, "."+apex) { // one list at a time
				return
			}
		}
	}
	for _, s := range m.Steps {
		if q, ok := strings.CutPrefix(s.Input, "dns "); ok && s.Status != "failed" {
			for _, h := range strings.Fields(q) {
				covered[h] = true
			}
		}
	}
	var todo []*Asset
	for _, a := range m.Assets {
		if a.Kind == "host" && strings.HasSuffix(a.Name, "."+apex) && !covered[a.Name] && len(m.linked(a.Name, "address", false)) == 0 {
			todo = append(todo, a)
		}
	}
	if len(todo) == 0 {
		return
	}
	slices.SortStableFunc(todo, func(x, y *Asset) int { a, _ := m.interest(x); b, _ := m.interest(y); return b - a })
	var names []string
	for _, a := range todo[:min(len(todo), batch)] {
		names = append(names, a.Name)
	}
	m.lead(Lead{Do: "dns", About: strings.Join(names, " "), Score: m.listOf(todo), Why: fmt.Sprintf("%d names of %s"+listWhy, len(todo), apex)})
}

// listOf: a list counts nearly as much as the best name in it, so that the seventh good name isn't lost among dull ones.
func (m *Map) listOf(best []*Asset) int {
	s, _ := m.interest(best[0])
	return max(listScore, s-10)
}

// Wildcard starts the note on a name for which DNS answers as for any other name there.
const (
	Wildcard = "any name there resolves (a wildcard)"
	wildWhy  = " resolve like any made-up name there, so DNS can't tell which exist. Their pages and certificates can"
	wildMost = 25
)

// Wildcards opens a look at the names in scope that DNS can't tell from made-up ones, a list at a time.
func (m *Map) Wildcards() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.InScope == nil {
		return
	}
	seen := map[string]bool{}
	for _, s := range m.Steps {
		if q, ok := strings.CutPrefix(s.Input, "look at "); ok {
			for _, h := range strings.Fields(q) {
				seen[h] = true
			}
		}
	}
	for _, l := range m.Leads {
		if l.State == "open" && strings.HasSuffix(l.Why, wildWhy) {
			return
		}
	}
	var todo []*Asset
	for _, a := range m.Assets {
		if a.Kind == "host" && !seen[a.Name] && slices.Contains(a.Notes, Wildcard) && m.ours(a.Name) && m.InScope(a.Name) {
			todo = append(todo, a)
		}
	}
	if len(todo) == 0 {
		return
	}
	slices.SortStableFunc(todo, func(x, y *Asset) int { a, _ := m.interest(x); b, _ := m.interest(y); return b - a })
	var names []string
	for _, a := range todo[:min(len(todo), wildMost)] {
		names = append(names, a.Name)
	}
	m.lead(Lead{Do: "probe", About: strings.Join(names, " "), Score: m.listOf(todo), Why: fmt.Sprintf("%d names", len(todo)) + wildWhy})
}

// UnderWildcard: any name beside h answers, so that h does shows nothing.
func (m *Map) UnderWildcard(h string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, zone, _ := strings.Cut(h, ".")
	return slices.ContainsFunc(m.Assets, func(a *Asset) bool {
		_, z, _ := strings.Cut(a.Name, ".")
		return z == zone && slices.Contains(a.Notes, Wildcard)
	})
}

// MailService: a name or a network that sends mail for its customers. Nothing of the target's runs there.
func MailService(s string) bool { return mailRE.MatchString(s) }

var mailRE = regexp.MustCompile(`(?i)sendgrid|mailgun|mailchimp|mandrill|sparkpost|postmark|mtasv\.net|exacttarget`)

// mailer: a mail service answers for this host.
func (m *Map) mailer(a *Asset) bool {
	for _, ip := range m.linked(a.Name, "address", false) {
		for _, as := range m.linked(ip, "in network", false) {
			if x := m.idx[as]; x != nil && MailService(first(x.Notes)) {
				return true
			}
		}
	}
	return slices.ContainsFunc(a.Notes, func(n string) bool { return strings.HasPrefix(n, "alias of ") && MailService(n) })
}

// Resolved opens what live hosts lead to: a look at those in scope, others' scans of the rest.
func (m *Map) Resolved(hosts []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	apexes := map[string]bool{}
	for _, h := range hosts {
		a := m.idx[h]
		if a == nil || !m.ours(h) {
			continue
		}
		apexes[Apex(h)] = true
		s, why := m.interest(a)
		if m.mailer(a) || slices.ContainsFunc(a.Notes, func(n string) bool { return strings.HasPrefix(n, "private address") }) {
			continue
		}
		if m.InScope != nil && m.InScope(h) {
			m.lead(Lead{Do: "probe", About: h, Score: s + 5, Why: strings.TrimPrefix(why+"; alive and in scope: what is it?", "; ")})
			if s >= 60 { // Jason: which ports first, then what they are
				m.lead(Lead{Do: "scan", About: h, Score: s - 8, Why: "in scope: what runs there besides the web site?"})
			}
		} else if s >= 60 {
			m.lead(Lead{Do: "ports", About: h, Score: s - 8, Why: strings.TrimPrefix(why+"; alive, not in scope: only what others saw", "; ")})
		}
	}
	for x := range apexes {
		m.nextBatch(x)
	}
}

// Site opens what a live page leads to. signs come from the page (tools/recon.go).
func (m *Map) Site(host string, signs []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range []struct {
		sign, why string
		score     int
	}{{"panel", "a product's own interface: which version, and what is known about it? (playbook cve-exploits)", 84},
		{"listing", "a folder listing: what lies there?", 82},
		{"login", "a login page: which product, which version? Name its documented default password to the user instead of trying it", 74},
		{"old", "looks old: which versions does it name?", 72},
		{"error", "answers with an error: is something behind it at another path or host name?", 50}} {
		if slices.Contains(signs, s.sign) {
			m.lead(Lead{Do: "look", About: host, Why: s.why, Score: s.score})
			return
		}
	}
}

// Port is an open port and what answers there.
type Port struct {
	N             int
	Name, Product string
}

func (p Port) String() string {
	return strings.TrimSpace(fmt.Sprintf("%d %s %s", p.N, p.Name, p.Product))
}

// Open opens what the open ports of a host lead to.
func (m *Map) Open(host string, ports []Port) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var rest []string
	for _, p := range ports {
		switch {
		case p.N == 80 || p.N == 443:
		case strings.Contains(p.Name, "http"):
			m.lead(Lead{Do: "probe", About: fmt.Sprintf("%s:%d", host, p.N), Score: 78, Why: "a web server on an unusual port: what is it?"})
		case p.N != 22 && p.N != 25 && p.N != 53:
			rest = append(rest, p.String())
		}
	}
	if len(rest) > 0 {
		m.lead(Lead{Do: "look", About: host, Score: 76, Why: "open besides the web: " + strings.Join(rest[:min(len(rest), 8)], ", ") + ". Should these be reachable, and what is known about the versions?"})
	}
}

var numRE = regexp.MustCompile(`^(.*?)(\d{1,3})([^0-9]*)$`)

// patterns (osm, not Jason): names come in series. api1 and api3 suggest api2; shop and shop-dev beside pay suggest pay-dev.
func (m *Map) patterns(apex string) {
	have, envs := map[string]bool{}, map[string]bool{}
	var subs []string
	for _, a := range m.Assets {
		if s, ok := strings.CutSuffix(a.Name, "."+apex); ok && a.Kind == "host" {
			subs, have[s] = append(subs, s), true
		}
	}
	var guess []string
	put := func(s string) {
		if h := s + "." + apex; !have[s] && !slices.Contains(guess, h) && len(guess) < 8 {
			guess = append(guess, h)
		}
	}
	type series struct{ lo, hi, n, width int }
	all := map[[2]string]*series{}
	var order [][2]string
	for _, s := range subs {
		if g := numRE.FindStringSubmatch(s); g != nil {
			k, n := [2]string{g[1], g[3]}, 0
			n, _ = strconv.Atoi(g[2])
			if all[k] == nil {
				all[k] = &series{lo: n, hi: n, width: len(g[2])}
				order = append(order, k)
			}
			x := all[k]
			x.lo, x.hi, x.n = min(x.lo, n), max(x.hi, n), x.n+1
		}
		for _, sep := range []string{"-", "."} {
			for _, e := range []string{"dev", "staging", "stage", "test", "qa", "uat"} {
				if base, ok := strings.CutSuffix(s, sep+e); ok && have[base] {
					envs[sep+e] = true
				}
			}
		}
	}
	for _, k := range order {
		if x := all[k]; x.n >= 2 && x.hi-x.lo < 30 && k[0] != "o" { // o1, o2: a mail service's senders
			for i := x.lo; i <= x.hi+1; i++ {
				put(fmt.Sprintf("%s%0*d%s", k[0], x.width, i, k[1]))
			}
		}
	}
	for _, s := range subs {
		for _, e := range []string{"-dev", ".dev", "-staging", ".staging", "-stage", ".stage", "-test", ".test", "-qa", ".qa", "-uat", ".uat"} {
			if envs[e] && !devRE.MatchString(s) && !dullRE.MatchString(s+".") {
				put(s + e)
			}
		}
	}
	if len(guess) > 0 {
		m.lead(Lead{Do: "dns", About: strings.Join(guess, " "), Score: 58, Why: "nobody lists these, but the known names of " + apex + " run in such a series"})
	}
}
