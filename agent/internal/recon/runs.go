package recon

import (
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// Runs is what stands before a host and what runs on it, as its answers give it away.
type Runs struct {
	Guards []string // firewalls and CDNs that requests pass: "Cloudflare". That it blocks something, nobody has shown
	Tech   []string // "nginx/1.18", "PHP"
	OS     []string // "Windows", "Linux (Ubuntu)"; two if a balancer has both behind it
}

type sign struct {
	name string
	re   *regexp.Regexp
}

func signs(list [][2]string) (out []sign) {
	for _, s := range list {
		out = append(out, sign{s[0], regexp.MustCompile(`(?im)` + s[1])})
	}
	return out
}

// Notes about a host that begin so: what recon_probe saw of it.
const (
	Behind = "behind "
	RunsOn = "runs "
)

var (
	// In the headers of an answer, each of which starts a line.
	guards = signs([][2]string{
		{"Cloudflare", `^cf-ray:|^server: *cloudflare|^set-cookie: *__cf`}, {"Akamai", `^server: *akamai|^x-akamai|^akamai-|^set-cookie: *(ak_bmsc|_abck|bm_sz)=`},
		{"CloudFront", `^x-amz-cf-(id|pop):|^server: *cloudfront`}, {"AWS WAF", `^x-amzn-waf-|^set-cookie: *aws-waf-token=`}, {"Fastly", `^x-fastly|^x-served-by: *cache-|^server: *fastly`},
		{"Imperva", `^x-iinfo:|^x-cdn: *(imperva|incapsula)|^set-cookie: *(incap_ses|visid_incap)`}, {"Sucuri", `^x-sucuri|^server: *sucuri`}, {"F5 BIG-IP", `^server: *big-?ip|^set-cookie: *bigipserver`},
		{"Azure Front Door", `^x-azure-ref:`}, {"DataDome", `^x-datadome|^set-cookie: *datadome=`}, {"HUMAN", `^set-cookie: *_px\w*=`}, {"FortiWeb", `^set-cookie: *fortiwafsid=`},
		{"Barracuda", `^set-cookie: *barra_counter_session=`}, {"ModSecurity", `^server:.*mod_security`}, {"Wallarm", `^server: *nginx-wallarm`}, {"Vercel", `^x-vercel-id:|^server: *vercel`}, {"Netlify", `^x-nf-request-id:|^server: *netlify`}})
	inHead = signs([][2]string{
		{"PHP", `^set-cookie: *phpsessid=`}, {"Java", `^set-cookie: *jsessionid=`}, {"ASP.NET", `^set-cookie: *asp\.net_sessionid=|^x-aspnet`}, {"Laravel", `^set-cookie: *laravel_session=`},
		{"Express", `^set-cookie: *connect\.sid=`}, {"Django", `^set-cookie: *csrftoken=`}, {"Jenkins", `^x-jenkins:`}, {"Drupal", `^x-drupal|^x-generator: *drupal`}, {"Next.js", `^x-nextjs`}})
	inPage = signs([][2]string{
		{"WordPress", `/wp-(content|includes)/`}, {"Next.js", `/_next/static/|__NEXT_DATA__`}, {"Nuxt", `/_nuxt/`}, {"Angular", `\sng-version=`}, {"Drupal", `/sites/default/files/`},
		{"Shopify", `cdn\.shopify\.com`}, {"Magento", `/static/version\d+/frontend/`}})
	namesIt  = regexp.MustCompile(`(?im)^(?:server|x-powered-by): *([^\r\n]{1,40})`)
	headRE   = regexp.MustCompile(`(?m)^HTTP/[\d.]+ \d{3}[^\n]*\n(?:[\w-]+:[^\n]*(?:\n|\z))*`)
	wafw00f  = regexp.MustCompile(`(?m)https?://([\w.-]+)\S* is behind ([^(\n]{2,40}?)(?: \(| WAF)`)
	colorsRE = regexp.MustCompile("\x1b\\[[0-9;]*m")
	addrRE   = regexp.MustCompile(`https?://([\w.-]+)`)
)

var (
	windowsRE = regexp.MustCompile(`(?i)\bwindows\b|\bwin(32|64)\b|microsoft[- ](iis|httpapi|terminal)|\basp\.net\b|\bms-wbt-server\b`)
	linuxRE   = regexp.MustCompile(`(?i)\b(?:(ubuntu|debian|centos|red ?hat|fedora|alpine|rocky|almalinux|amazon linux|suse)|linux)\b`)
	osInfo    = regexp.MustCompile(`(?m)^(?:Service Info:.*\bOS|Running|OS details): *([^\n]+)`) // nmap, -sV and -O
	distros   = map[string]string{"ubuntu": "Ubuntu", "debian": "Debian", "centos": "CentOS", "redhat": "Red Hat", "red hat": "Red Hat", "fedora": "Fedora", "alpine": "Alpine",
		"rocky": "Rocky", "almalinux": "AlmaLinux", "amazon linux": "Amazon", "suse": "SUSE"}
)

// osIn is the system that a program's name gives away: "Apache/2.4.41 (Ubuntu)", "Microsoft-IIS/10.0". "" if it doesn't.
func osIn(s string) string {
	if strings.Contains(strings.ToLower(s), "xrdp") { // speaks as Windows does, on Linux
		return "Linux"
	}
	if windowsRE.MatchString(s) {
		return "Windows"
	}
	out := ""
	for _, g := range linuxRE.FindAllStringSubmatch(s, -1) {
		if g[1] != "" {
			return "Linux (" + distros[strings.ToLower(g[1])] + ")"
		}
		out = "Linux"
	}
	return out
}

func (r *Runs) on(os string) {
	kind, _, _ := strings.Cut(os, " ")
	if i := slices.IndexFunc(r.OS, func(x string) bool { return strings.HasPrefix(x, kind) }); os != "" && i < 0 {
		r.OS = append(r.OS, os)
	} else if os != "" && len(os) > len(r.OS[i]) {
		r.OS[i] = os
	}
}

func (r *Runs) add(o Runs) {
	name := func(s string) string { return strings.ToLower(versionRE.ReplaceAllString(s, "")) }
	put := func(l *[]string, s string) {
		if s = strings.TrimSpace(s); s == "" {
			return
		}
		if i := slices.IndexFunc(*l, func(x string) bool { return name(x) == name(s) }); i < 0 {
			*l = append(*l, s)
		} else if len(s) > len((*l)[i]) { // the one with a version says more
			(*l)[i] = s
		}
	}
	for _, g := range o.Guards {
		put(&r.Guards, g)
	}
	for _, s := range o.OS {
		r.on(s)
	}
	for _, t := range o.Tech {
		r.on(osIn(t))
		if g := guardIn(t); g != "" { // it names itself as the server
			put(&r.Guards, g)
		} else {
			put(&r.Tech, t)
		}
	}
}

// guardIn: a server's own name is that of a firewall or CDN: "cloudflare", "Cloudflare http proxy".
func guardIn(server string) string {
	for _, g := range guards {
		if strings.HasPrefix(strings.ToLower(server), strings.ToLower(g.name)) || g.re.MatchString("server: "+server) {
			return g.name
		}
	}
	return ""
}

// RunsIn reads one answer with its headers. Of several, as after a redirect, only the first is from the host that was asked.
func RunsIn(answer string) (r Runs) {
	answer = strings.ReplaceAll(answer, "\r\n", "\n")
	at := headRE.FindStringIndex(answer)
	if at == nil {
		return r
	}
	head, page := answer[at[0]:at[1]], answer[at[1]:]
	if headRE.MatchString(page) {
		page = ""
	}
	var o Runs
	for _, m := range namesIt.FindAllStringSubmatch(head, -1) {
		o.Tech = append(o.Tech, m[1])
	}
	for _, l := range []struct {
		to    *[]string
		signs []sign
		in    string
	}{{&o.Guards, guards, head}, {&o.Tech, inHead, head}, {&o.Tech, inPage, page}} {
		for _, s := range l.signs {
			if s.re.MatchString(l.in) && !slices.ContainsFunc(o.Tech, func(t string) bool { return strings.HasPrefix(strings.ToLower(t), strings.ToLower(s.name)) }) {
				*l.to = append(*l.to, s.name)
			}
		}
	}
	r.add(o)
	return r
}

// Notes are the notes that keep it with a host.
func (r Runs) Notes() (out []string) {
	if len(r.Guards) > 0 {
		out = append(out, Behind+strings.Join(r.Guards, ", "))
	}
	if len(r.Tech) > 0 {
		out = append(out, RunsOn+strings.Join(r.Tech, ", "))
	}
	return out
}

// theirs: the assets that aren't somebody else's. Not idx: the graph reads a map from its file, without one.
func (m *Map) theirs() map[string]bool {
	out := map[string]bool{}
	for _, a := range m.Assets {
		out[a.Name] = a.Own != No
	}
	return out
}

// Runs tells it for each asset of which something is known: from its notes, and from the answers to calls about one host.
func (m *Map) Runs() map[string]Runs {
	m.mu.Lock()
	defer m.mu.Unlock()
	all, theirs := map[string]Runs{}, m.theirs()
	put := func(name string, o Runs) {
		if theirs[name] && len(o.Guards)+len(o.Tech)+len(o.OS) > 0 {
			r := all[name]
			r.add(o)
			all[name] = r
		}
	}
	for _, a := range m.Assets {
		var o Runs
		for _, n := range a.Notes {
			if l, ok := strings.CutPrefix(n, Behind); ok {
				o.Guards = append(o.Guards, strings.Split(l, ", ")...)
			} else if l, ok := strings.CutPrefix(n, OpenPorts); ok {
				for _, p := range strings.Split(l, ", ") {
					o.on(osIn(p))
				}
			}
		}
		t := a.tech()
		for _, k := range sortedKeys(t) {
			o.Tech = append(o.Tech, t[k])
		}
		put(a.Name, o)
	}
	for _, s := range m.Steps {
		switch s.Tool {
		case "http_request", "request_as", "run_shell":
			for _, g := range wafw00f.FindAllStringSubmatch(colorsRE.ReplaceAllString(s.Out, ""), -1) {
				put(strings.ToLower(g[1]), Runs{Guards: []string{g[2]}})
			}
			if h := OnlyHost(s.Input); h != "" {
				put(h, RunsIn(s.Out))
			}
			if on := append(Names(s.Input), Addresses(s.Input)...); len(on) == 1 {
				for _, g := range osInfo.FindAllStringSubmatch(s.Out, -1) {
					put(on[0], Runs{OS: []string{osIn(g[1])}})
				}
			}
		}
	}
	return all
}

// OnlyHost is the host that all addresses in a call are on, "" if there are several, or none.
func OnlyHost(input string) (host string) {
	for _, g := range addrRE.FindAllStringSubmatch(input, -1) {
		if h := strings.ToLower(strings.TrimSuffix(g[1], ".")); host != "" && h != host {
			return ""
		} else {
			host = h
		}
	}
	return host
}

// Scripts is the tool of a step that holds what a script names: its input is the script's or page's address, its output the addresses, a line each.
const Scripts = "scripts"

// Weighty: a name that sounds like accounts, rights, money or files.
var Weighty = regexp.MustCompile(`(?i)admin|internal|debug|graphql|auth|login|token|session|passw|secret|key|user|account|role|permission|invite|payment|billing|order|refund|upload|import|export|download|file|webhook|callback|proxy|redirect`)

// slotRE: a place in an address that the script fills in: "/notes/${e.id}", "/notes/{id}", "/notes/<id>". It becomes "/notes/:id".
var slotRE = regexp.MustCompile(`\$?\{(?:\w+\.)*(\w+)\}|<(\w+)>`)

// Endpoints gives those that scripts name, on the hosts of the map, the Weighty ones first, at most `most` on a host.
func (m *Map) Endpoints(most int) (out []Endpoint) {
	m.mu.Lock()
	defer m.mu.Unlock()
	seen, theirs := map[string]bool{}, m.theirs()
	var all []Endpoint
	for _, s := range m.Steps {
		base, err := url.Parse(s.Input)
		if s.Tool != Scripts || err != nil || base.Host == "" {
			continue
		}
		for _, l := range strings.Split(s.Out, "\n") {
			l = slotRE.ReplaceAllString(strings.TrimSpace(l), ":$1$2")
			if l == "" || strings.ContainsAny(l, "…${}`*") {
				continue
			}
			if !strings.Contains(l, "://") && l[0] != '/' { // "api/v1/users": from the root, as apps mean it
				l = "/" + l
			}
			u, err := base.Parse(l)
			if err != nil {
				continue
			}
			u.RawQuery, u.Fragment, u.User, u.Host = "", "", nil, strings.ToLower(u.Host)
			host := u.Hostname()
			if k := u.String(); theirs[host] && !seen[k] {
				seen[k] = true
				all = append(all, Endpoint{k, host, s})
			}
		}
	}
	slices.SortStableFunc(all, func(x, y Endpoint) int {
		return map[bool]int{false: 1}[Weighty.MatchString(x.path())] - map[bool]int{false: 1}[Weighty.MatchString(y.path())]
	})
	on := map[string]int{}
	for _, e := range all {
		if on[e.Host]++; on[e.Host] <= most {
			out = append(out, e)
		}
	}
	return out
}

type Endpoint struct {
	URL, Host string
	Step      Step // that found it
}

func (e Endpoint) path() string { _, p, _ := strings.Cut(e.URL, e.Host); return p }

// Program is one that an answer names with its version. Plugin: one of WordPress.
type Program struct {
	Name, Version string
	Plugin        bool
}

var (
	// "Apache/2.4.49 (Unix) OpenSSL/1.1.1k", "OpenSSH 7.2p2 Ubuntu", "Jetty(9.4.11.v20180605)"
	programRE = regexp.MustCompile(`([A-Za-z][\w.+-]*(?: [A-Za-z][\w.+-]*){0,3})(?:[/ ]|\()v?(\d+(?:\.\d+)+[\w-]*(?:\.v\d+)?)`)
	sayRE     = regexp.MustCompile(`(?im)^(?:server|x-powered-by|x-generator): *([^\r\n]{1,200})`)
	jenkinsRE = regexp.MustCompile(`(?im)^x-jenkins: *(\d+(?:\.\d+)+)`)
	madeByRE  = regexp.MustCompile(`(?i)<meta[^>]{0,80}\bname=["']generator["'][^>]{0,80}\bcontent=["']([^"']{1,80})`)
	signedRE  = regexp.MustCompile(`(?i)<(?:address|h3|title)>\s*([A-Za-z][\w -]{1,30}/\d[^<]{1,60})`) // at the foot of an error page
	nmapRE    = regexp.MustCompile(`(?m)^\d{1,5}/(?:tcp|udp) +open +\S+ +([^\r\n]+)`)
	pluginRE  = regexp.MustCompile(`/wp-content/(?:plugins|themes)/([a-z0-9-]{2,60})/[^\s"'<>]{1,200}?[?&](?:amp;|#038;)?ver=(\d+(?:\.\d+)+)`)
	noProgram = regexp.MustCompile(`(?i)^(http|https|protocol|tls|ssl|ssh|asp\.net|version|v|unix|linux|via)$`)
)

func programs(said string) (ps []Program) {
	for _, g := range programRE.FindAllStringSubmatch(said, -1) {
		if !noProgram.MatchString(g[1]) {
			ps = append(ps, Program{Name: g[1], Version: g[2]})
		}
	}
	return ps
}

// Software is what an answer says that runs there, with a version: in its headers, its page, or to nmap.
func Software(answer string) (ps []Program) {
	for _, re := range []*regexp.Regexp{sayRE, madeByRE, signedRE, nmapRE} {
		for _, g := range re.FindAllStringSubmatch(answer, -1) {
			ps = append(ps, programs(g[1])...)
		}
	}
	for _, g := range jenkinsRE.FindAllStringSubmatch(answer, -1) {
		ps = append(ps, Program{Name: "Jenkins", Version: g[1]})
	}
	plugins, own := map[string]string{}, ""
	for _, p := range ps {
		if strings.EqualFold(p.Name, "WordPress") {
			own = p.Version
		}
	}
	for _, g := range pluginRE.FindAllStringSubmatch(answer, -1) {
		if v, ok := plugins[g[1]]; ok && v != g[2] { // its files carry the numbers of the libraries in it: which is its own?
			plugins[g[1]] = ""
		} else {
			plugins[g[1]] = g[2]
		}
	}
	for _, n := range sortedKeys(plugins) {
		if v := plugins[n]; v != "" && v != own { // without a number of its own a file gets WordPress's
			ps = append(ps, Program{Name: n, Version: v, Plugin: true})
		}
	}
	var out []Program
	for _, p := range ps {
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// Software is what a note about a host says that runs there: "https 200 (nginx/1.18.0)", "open ports: 22 ssh OpenSSH 7.2p2".
func (f Fact) Software() (ps []Program) {
	t := (&Asset{Notes: []string{f.Note}}).tech()
	for _, k := range sortedKeys(t) {
		ps = append(ps, programs(t[k])...)
	}
	return ps
}

// Fits opens a lead: a program on host has a version that known bugs fit.
func (m *Map) Fits(host, program, bugs string, attacked bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	score := 78
	if attacked {
		score = 86
	}
	for _, l := range m.Leads { // the same version on many hosts is one lead: recon_map same_tech lists them
		if l.Do == "cve" && strings.HasPrefix(l.Why, program+": ") {
			return
		}
	}
	m.lead(Lead{Do: "cve", About: host, Score: score, Why: program + ": " + bugs + ". Does it apply here? (playbook cve-exploits; recon_map same_tech: where else it runs)"})
}
