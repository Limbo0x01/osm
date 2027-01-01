package bounty

import (
	"errors"
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"osm/internal/recon"
	"osm/internal/scope"
)

// Scope is what osm makes of a program's scope.
type Scope struct {
	Allow, Deny []string
	Left        []Note // in scope, but not added
	Inexact     []Note // exclusions osm can't keep as they are written, and what it did instead
	List        string // Allow and Deny, as /scope takes them
}

type Note struct{ What, Why string }

// maxRules: osm looks every name up, and the model is told the whole list.
const maxRules = 1000

var (
	hostKinds = regexp.MustCompile(`^(url|wildcard|ip_address|cidr|api|website|network|iprange|web-application)$`)
	appKinds  = regexp.MustCompile(`^(.*(android|ios|_app_id|_apk|_ipa)|testflight|mobile-application|source_code|smart_contract|ai_model)$`) // com.acme.app is no host

	hostRE     = regexp.MustCompile(`^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$`)
	globRE     = regexp.MustCompile(`^[a-z0-9_*-]+(\.[a-z0-9_*-]+)*$`)
	insideRE   = regexp.MustCompile(`\.(local|localhost|internal|intranet|lan|home|corp|localdomain|arpa|onion)$`)
	rangeRE    = regexp.MustCompile(`(\d+\.\d+\.\d+\.\d+)\s*[-–]\s*(\d+\.\d+\.\d+\.\d+)`)
	addressRE  = regexp.MustCompile(`^(\d{1,3}\.\d{1,3})\.[\d.]*[-*x]`)           // 10.0.3.*, 10.0.3.5-9
	blankRE    = regexp.MustCompile(`<[^>]*>|\{[^}]*\}|\[[^\]:]*\]|%[^%\s]*%|#+`) // <your-shop>, {com,jp}, [1-9], %user%
	choiceRE   = regexp.MustCompile(`\([^)\s]*\)\.|\.\([^)\s]*\)`)                // (se|fi).acme.com, acme.(com|de)
	excludesRE = regexp.MustCompile(`(?i)exclu(d|s)|except|\bout[- ]?of[- ]?(the )?scope|not (be )?(in|part of|within) (the )?scope|off[- ]limits|unless|other than|(do not|don't|never|avoid) (test|attack|scan|target)`)

	// registries' endings that recon.Apex doesn't know, and zones where every name is another customer's. shortcut: no public suffix list; add what is missing
	endingRE = regexp.MustCompile(`^(sch|mil|int|info|biz|name|pro|web|nom|gob|asso|coop|priv|med|ltd|plc|k12|firm|ind|gen|id|asn|me|ed|tm|press|store|shop)\.[a-z]{2}$`)
	sharedRE = regexp.MustCompile(`^((uk|us|eu|de|br|cn|jpn|za|ru|sa|se|gb|hu|no|qc|co)\.com|(uk|gb|se|jp|in|hu)\.net|(eu|us|ae)\.org|` +
		`(.*\.)?(amazonaws\.com(\.cn)?|elasticbeanstalk\.com|appspot\.com|run\.app|cloudapp\.azure\.com|core\.windows\.net|digitaloceanspaces\.com|railway\.app)|` +
		`cloudfront\.net|awsapprunner\.com|herokuapp\.com|(github|gitlab|readthedocs)\.io|githubusercontent\.com|netlify\.app|vercel\.app|now\.sh|(pages|workers|r2|fly|deno)\.dev|web\.app|firebaseapp\.com|cloudfunctions\.net|blogspot\.com|` +
		`azurewebsites\.net|azurestaticapps\.net|azureedge\.net|azurefd\.net|cloudapp\.net|trafficmanager\.net|myshopify\.com|onrender\.com|ngrok(-free)?\.(io|app|dev)|wordpress\.com|wpengine\.com|ondigitalocean\.app|(fastly|akamai|edgekey|edgesuite|akamaized)\.net|canva-apps\.(com|cn))$`)
)

var insideNets = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("224.0.0.0/3"),
}

// ownSide: never reached, whatever a host of the program resolves to. Its DNS is a stranger's.
var ownSide = []string{"!10.0.0.0/8", "!100.64.0.0/10", "!127.0.0.0/8", "!169.254.0.0/16", "!172.16.0.0/12", "!192.168.0.0/16", "!::1", "!fc00::/7", "!fe80::/10"}

// network gives an allowed network as a rule. One of the user's own side is never taken from a stranger's list.
func network(p netip.Prefix) (rule, why string) {
	if p != p.Masked() {
		return "", "unclear: an address or a whole network?"
	}
	if p.Addr().Is6() && !(netip.MustParsePrefix("2000::/3").Contains(p.Addr()) && p.Bits() >= 3) ||
		slices.ContainsFunc(insideNets, p.Overlaps) {
		return "", "holds private addresses, which would be those of your own network"
	}
	if p.IsSingleIP() {
		return p.Addr().String(), ""
	}
	return p.String(), ""
}

// split takes a target apart: https://user@host:8443/path.
func split(s string) (scheme, host, port, rest string) {
	if i := strings.Index(s, "://"); i >= 0 {
		scheme, s = s[:i], s[i+3:]
	}
	if i := strings.IndexAny(s, `/?#\`); i >= 0 {
		s, rest = s[:i], s[i:]
	}
	if a, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return scheme, a.Unmap().String(), "", rest
	}
	if i := strings.LastIndexByte(s, ':'); i >= 0 {
		s, port = s[:i], s[i+1:]
	}
	return scheme, strings.TrimSuffix(strings.Trim(s, "[]"), "."), port, rest
}

// whole: the port and the path don't narrow a target to a part of its host.
func whole(port, rest string) bool {
	return (port == "" || port == "80" || port == "443") && strings.Trim(rest, "/*") == ""
}

// allow turns one target into a rule that covers no more than it says, or says why not.
func allow(s string) (rule, why string) {
	s = strings.ToLower(s)
	if p, err := netip.ParsePrefix(s); err == nil {
		return network(p)
	}
	scheme, host, port, rest := split(s)
	switch {
	case scheme != "" && scheme != "http" && scheme != "https" && scheme != "ws" && scheme != "wss":
		return "", "not a web address"
	case strings.Trim(rest, "/*") != "":
		return "", "only a part of the host is in scope, and osm's scope is whole hosts"
	case !whole(port, ""):
		return "", "only one port is in scope, and osm's scope is whole hosts"
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return network(netip.PrefixFrom(a.WithZone(""), a.BitLen()))
	}
	name := strings.TrimPrefix(host, "*.")
	switch {
	case strings.ContainsFunc(name, func(r rune) bool { return r > unicode.MaxASCII }):
		return "", "not in ASCII: add it yourself in its xn-- form"
	case strings.Contains(name, "*"):
		return "", "osm knows * only as the whole first part, as in *.acme.com"
	case !hostRE.MatchString(name) || len(name) > 253:
		return "", "not clearly a host or a network"
	case insideRE.MatchString(name):
		return "", "a name of private networks, which would be your own"
	case recon.Apex("x."+name) == "x."+name || endingRE.MatchString(name) || name != host && sharedRE.MatchString(name):
		return "", "an ending under which everybody has names"
	}
	return host, ""
}

// denied gathers the exclusions while the entries are read.
type denied struct {
	hosts map[string]bool // true: with every name under it
	wild  map[string]bool // acme.com for *.acme.com
	nets  []netip.Prefix
	globs []string
	hides bool // an entry is blacked out
}

// take reads every host and network in the text of an exclusion. When in doubt it takes too much. exact: the text said
// just that; did says what was taken otherwise.
func (d *denied) take(text string) (exact bool, did []string) {
	text = strings.ReplaceAll(strings.ToLower(text), "**", "") // bold, or any path
	text = choiceRE.ReplaceAllStringFunc(text, func(s string) string {
		if s[0] == '.' {
			return ".*"
		}
		return "*."
	})
	text = blankRE.ReplaceAllString(text, "*")
	toks := strings.FieldsFunc(text, func(r rune) bool { return unicode.IsSpace(r) || strings.ContainsRune(",;|()<>{}\"'`→", r) })
	exact = len(toks) > 0
	for _, t := range toks {
		if t = strings.TrimRight(t, ".:!?"); t == "" {
			continue
		}
		if p, err := netip.ParsePrefix(t); err == nil {
			d.nets, did = append(d.nets, p.Masked()), append(did, p.Masked().String())
			continue
		}
		if m := addressRE.FindStringSubmatch(t); m != nil {
			if p, err := netip.ParsePrefix(m[1] + ".0.0/16"); err == nil {
				d.nets, did, exact = append(d.nets, p), append(did, p.String()), false
				continue
			}
		}
		scheme, host, port, rest := split(t)
		if i := strings.LastIndexByte(host, '@'); i >= 0 {
			if host = host[i+1:]; scheme == "" { // a mail address
				exact = false
				continue
			}
		}
		if strings.HasPrefix(host, ".") && strings.Count(host, ".") > 1 { // .acme.com; not .net
			host = "*" + host
		}
		ls := strings.Split(host, ".")
		for i, l := range ls {
			if strings.ContainsFunc(l, func(r rune) bool { return r > unicode.MaxASCII }) {
				ls[i], exact = "xn--*", false
			}
		}
		host = strings.Join(ls, ".")
		name := strings.TrimPrefix(host, "*.")
		all := whole(port, rest)
		if n, ok := strings.CutSuffix(name, "*"); ok && hostRE.MatchString(n) { // acme.com*: any path
			name, host, exact = n, strings.TrimSuffix(host, "*"), false
		}
		a, err := netip.ParseAddr(host)
		switch {
		case err == nil:
			p := netip.PrefixFrom(a.WithZone(""), a.BitLen())
			d.nets, did = append(d.nets, p), append(did, a.String())
		case hostRE.MatchString(name) && name != host:
			d.wild[name], did = true, append(did, host)
		case hostRE.MatchString(name):
			d.hosts[name], did = d.hosts[name] || all, append(did, name)
		case strings.Contains(host, "*") && globRE.MatchString(host) && strings.ContainsFunc(host, unicode.IsLetter) && (strings.Contains(host, ".") || len(toks) == 1):
			d.globs, did, all = append(d.globs, host), append(did, "(whatever "+host+" could match is left out)"), false
		default:
			all, rest = false, t
		}
		if exact = exact && all; !strings.Contains(rest, "*") {
			for _, n := range recon.Names(rest) { // status.acme.com/help.acme.com, a link in a link
				d.hosts[n], did = true, append(did, n)
			}
		}
	}
	return exact, did
}

func one(s string) string {
	return strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) { // zero width, or turns the writing direction
			return -1
		}
		return r
	}, s)), " ")
}

// ranges writes 10.0.0.0 - 10.0.0.255 as networks.
func ranges(s string) string {
	return rangeRE.ReplaceAllStringFunc(s, func(r string) string {
		m := rangeRE.FindStringSubmatch(r)
		a, err1 := netip.ParseAddr(m[1])
		b, err2 := netip.ParseAddr(m[2])
		if err1 != nil || err2 != nil || b.Less(a) {
			return r
		}
		var out []string
		for a.IsValid() && !b.Less(a) {
			p := netip.PrefixFrom(a, 32)
			for p.Bits() > 0 {
				q := netip.PrefixFrom(a, p.Bits()-1)
				if q.Masked() != q || b.Less(last(q)) {
					break
				}
				p = q
			}
			out, a = append(out, p.String()), last(p).Next()
		}
		return strings.Join(out, " ")
	})
}

func last(p netip.Prefix) netip.Addr {
	b := p.Addr().As4()
	for i := p.Bits(); i < 32; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	return netip.AddrFrom4(b)
}

func convert(platform string, raw []byte) (s Scope, err error) {
	es, err := entries(platform, raw)
	if err != nil {
		return s, err
	}
	d := denied{hosts: map[string]bool{}, wild: map[string]bool{}}
	from := map[string]string{} // rule -> as the program wrote it
	var inNotes []string
	for _, e := range es {
		id, hidden := ranges(one(e.id)), strings.Contains(e.id, "█")
		left := func(why string) { s.Left = append(s.Left, Note{id, why}) }
		switch {
		case e.out && hidden:
			d.hides = true
		case e.out && appKinds.MatchString(e.kind):
			s.Inexact = append(s.Inexact, Note{id, "an app or code, not a host: nothing to exclude"})
		case e.out:
			exact, did := d.take(id)
			_, more := d.take(e.more)
			if did = append(did, more...); len(did) == 0 && (hostKinds.MatchString(e.kind) || e.kind == "other" || e.kind == "") { // "Our shop", and the address is in the note
				_, did = d.take(one(e.note))
			}
			if len(did) == 0 {
				s.Inexact = append(s.Inexact, Note{id, "words only: osm can't enforce this, so keep to it yourself"})
			} else if !exact {
				slices.Sort(did)
				s.Inexact = append(s.Inexact, Note{id, "excluded as a whole: " + strings.Join(slices.Compact(did), " ")})
			}
		default:
			says := excludesRE.MatchString(e.note)
			if says {
				inNotes = append(inNotes, one(e.note))
			}
			if excludesRE.MatchString(id) { // "all of acme.com except www.acme.com"
				inNotes = append(inNotes, id)
			}
			if hidden {
				left("blacked out in the public data")
				continue
			}
			if !hostKinds.MatchString(e.kind) {
				left("not a web asset (" + strings.ReplaceAll(e.kind, "_", " ") + ")")
				continue
			}
			rules, why := []string{}, "not clearly a host or a network"
			for _, t := range strings.FieldsFunc(id, func(r rune) bool { return r == ',' || r == ' ' }) {
				r, no := allow(t)
				if r == "" {
					rules, why = nil, no
					break
				}
				rules = append(rules, r)
			}
			switch {
			case len(rules) == 0:
				left(why)
			case says:
				left("the program's note on it names exceptions: " + one(e.note))
			default:
				for _, r := range rules {
					if from[r] == "" {
						from[r], s.Allow = id, append(s.Allow, r)
					}
				}
			}
		}
	}

	// An exception in a note can lie under another wildcard. A host the program lists by itself stays: notes name those too.
	var kept []string
	n := denied{hosts: map[string]bool{}, wild: map[string]bool{}}
	for _, t := range inNotes {
		n.take(t)
	}
	for h, all := range n.hosts {
		if from[h] == "" {
			d.hosts[h] = d.hosts[h] || all
		} else {
			kept = append(kept, h)
		}
	}
	for w := range n.wild {
		if !s.names(w) {
			d.wild[w] = true
		}
	}
	d.globs = append(d.globs, n.globs...)
	for _, p := range n.nets {
		if from[p.String()] == "" && from[p.Addr().String()] == "" {
			d.nets = append(d.nets, p)
		}
	}

	d.rules(&s)
	d.drop(&s)
	if len(s.Allow) == 0 {
		return s, errors.New("nothing in the program's scope is a host or a network that osm can take over")
	}
	if len(s.Allow)+len(s.Deny) > maxRules { // what a wildcard holds anyway can go
		all := slices.Clone(s.Allow)
		s.Allow = slices.DeleteFunc(s.Allow, func(a string) bool {
			return slices.ContainsFunc(all, func(w string) bool { return w[0] == '*' && len(a) > len(w)-1 && a != w && strings.HasSuffix(a, w[1:]) })
		})
	}
	s.List = strings.Join(slices.Concat(s.Allow, s.Deny, ownSide), ",")
	if n := len(s.Allow) + len(s.Deny); n > maxRules {
		return s, fmt.Errorf("the program's scope makes %d entries, more than the %d osm can work with: pick the part you want to test and set it with /scope", n, maxRules)
	}
	sc, err := scope.Parse(s.List)
	if err != nil {
		return s, err
	}
	slices.Sort(kept)
	for _, h := range kept {
		if sc.CheckURL("http://"+h) == nil {
			s.Inexact = append(s.Inexact, Note{h, "allowed, because the program lists it by itself, but a note that speaks of exceptions names it too: read it on the program's page"})
		}
	}
	// what the allowed hosts of the list already hold needs no mention
	s.Left = slices.DeleteFunc(s.Left, func(n Note) bool {
		_, host, _, _ := split(strings.ToLower(n.What))
		return strings.HasPrefix(n.Why, "only") && sc.CheckURL("http://"+strings.Replace(host, "*.", "any.", 1)) == nil
	})
	return s, nil
}

// rules writes the exclusions. A host takes the names under it along, and a wildcard the host above it, unless the program
// has that in its scope by itself.
func (d *denied) rules(s *Scope) {
	for h, all := range d.hosts {
		s.Deny = append(s.Deny, "!"+h)
		if all && !s.names(h) {
			s.Deny = append(s.Deny, "!*."+h)
		}
	}
	for w := range d.wild {
		s.Deny = append(s.Deny, "!*."+w)
		if !slices.Contains(s.Allow, w) {
			s.Deny = append(s.Deny, "!"+w)
		}
	}
	for _, p := range d.nets {
		if p.IsSingleIP() {
			s.Deny = append(s.Deny, "!"+p.Addr().String())
		} else {
			s.Deny = append(s.Deny, "!"+p.String())
		}
	}
	slices.Sort(s.Deny)
	s.Deny = slices.Compact(s.Deny)
}

// names: something under domain is allowed.
func (s *Scope) names(domain string) bool {
	return slices.ContainsFunc(s.Allow, func(a string) bool {
		return a != domain && strings.HasSuffix("."+strings.TrimPrefix(a, "*."), "."+domain)
	})
}

// drop takes out of Allow what is excluded, and what holds an exclusion that no rule can express.
func (d *denied) drop(s *Scope) {
	no, _ := scope.Parse(strings.ReplaceAll(strings.Join(s.Deny, ","), "!", ""))
	s.Allow = slices.DeleteFunc(s.Allow, func(a string) bool {
		base, wild := strings.CutPrefix(a, "*.")
		p, err := netip.ParsePrefix(a)
		why := ""
		switch {
		case err == nil:
			if slices.ContainsFunc(d.nets, func(n netip.Prefix) bool { return n.Bits() <= p.Bits() && n.Contains(p.Addr()) }) {
				why = "excluded by the program"
			}
		case wild && slices.ContainsFunc(s.Deny, func(n string) bool { return strings.HasPrefix(n, "!*.") && strings.HasSuffix("."+base, n[2:]) }):
			why = "excluded by the program"
		case !wild && no.CheckURL("http://"+bracket(a)) == nil:
			why = "excluded by the program"
		}
		for _, g := range d.globs {
			// some name fits both *.base and the pattern when what follows the pattern's last * fits the end of .base, or the other way round
			tail := g[strings.LastIndexByte(g, '*')+1:]
			hit, _ := path.Match(g, a)
			if wild {
				hit = strings.HasSuffix("."+base, tail) || strings.HasSuffix(tail, "."+base)
			}
			if hit && why == "" {
				why = "holds hosts that are excluded as " + g + ", which osm's scope can't express"
			}
		}
		if why == "" && d.hides && (wild || err == nil) {
			why = "the program excludes something that is blacked out in the public data, and it could be in here"
		}
		if why != "" {
			s.Left = append(s.Left, Note{a, why})
		}
		return why != ""
	})
}

func bracket(h string) string {
	if strings.Contains(h, ":") {
		return "[" + h + "]"
	}
	return h
}
