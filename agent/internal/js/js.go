// Package js reads an app's browser code as a researcher does: what it calls and with which fields, the names it knows
// (roles, flags, routes), keys left in it, and the places where it trusts what another site or an address says.
//
// shortcut: patterns and brackets, no JavaScript parser. A value is followed through variables of one file, by the last
// assignment before its use. What it says is a lead; the proof tools decide.
package js

import (
	"fmt"
	"math"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// Find is one thing worth knowing, and where it stands.
type Find struct {
	Kind string // sink, key, call, graphql, role, flag or route
	Text string
	At   string // file:line, of the code as Lines gives it
	Code string // the code around it
	For  string // call: the role that the code around it checks, as in isAdmin && <Refunds/>
	// sink: where a ready prove_xss value goes, and the shape that fits the sink; "" = no ready address
	Param string // the address parameter it reads
	Hash  bool   // it reads the part after # instead
	Try   string // a payload shape holding {{osm}}
	pos   int
}

type def struct {
	pos  int
	from string // where the value comes from, if an attacker can choose it; "" = he can't
}

type reader struct {
	file, code string
	lines      []int // where each line starts
	more       []int // and where Lines starts another
	defs       map[string][]def
	consts     map[string][]def // addresses kept in a name
	finds      []Find
	seen       map[string]bool
}

// Read lists what is in one file, each thing once, in the order of the code.
func Read(file, code string) []Find {
	r := &reader{file: file, code: code, lines: []int{0}, more: breaks(code), defs: map[string][]def{}, consts: map[string][]def{}, seen: map[string]bool{}}
	for i := range len(code) {
		if code[i] == '\n' {
			r.lines = append(r.lines, i+1)
		}
	}
	r.names()
	r.keys()
	r.calls()
	r.follow()
	r.gates()
	r.sinks()
	sort.SliceStable(r.finds, func(i, j int) bool { return r.finds[i].pos < r.finds[j].pos })
	return r.finds
}

func (r *reader) add(kind string, pos int, text string) int {
	if text == "" || r.seen[kind+text] {
		return -1
	}
	r.seen[kind+text] = true
	n := sort.SearchInts(r.lines, pos+1) // the line's number, from 1
	from, to := r.lines[n-1], len(r.code)
	if n < len(r.lines) {
		to = r.lines[n] - 1
	}
	at := fmt.Sprintf("%s:%d", r.file, n+sort.SearchInts(r.more, pos+1))
	if to-from > 300 {
		from, to = max(from, pos-100), min(to, pos+200)
	}
	r.finds = append(r.finds, Find{Kind: kind, Text: text, At: at, Code: strings.TrimSpace(strings.ToValidUTF8(r.code[from:to], "")), pos: pos})
	return len(r.finds) - 1
}

var paramNameRE = regexp.MustCompile(`the address parameter "([^"]+)"`)

// sink names a lead, and where the value comes from the address, what to try there with prove_xss.
func (r *reader) sink(pos int, from, what, shape string) {
	i := r.add("sink", pos, from+" "+what)
	if i < 0 || shape == "" {
		return
	}
	if m := paramNameRE.FindStringSubmatch(from); m != nil {
		r.finds[i].Param, r.finds[i].Try = m[1], shape
	} else if strings.Contains(from, "after #") {
		r.finds[i].Hash, r.finds[i].Try = true, shape
	}
}

// ---- brackets and strings

// quoted: where the string that starts at i ends; i itself when it doesn't (an apostrophe in a text or a pattern).
func quoted(s string, i int) int {
	for j := i + 1; j < len(s); j++ {
		switch {
		case s[j] == '\\':
			j++
		case s[j] == s[i]:
			return j
		case s[j] == '\n' && s[i] != '`':
			return i
		case s[i] == '`' && s[j] == '$' && j+1 < len(s) && s[j+1] == '{':
			j = end(s, j+2, false)
			for j < len(s) && s[j] != '}' { // a comma, say
				j = end(s, j+1, false)
			}
		}
	}
	return i
}

const reach = 20000 // characters one expression may have

// end: where the expression at i stops: at a comma, a semicolon or a bracket that closes what stands around it. With lines
// also where its line ends, unless it clearly goes on.
func end(s string, i int, lines bool) int {
	depth := 0
	for j := i; j < len(s) && j < i+reach; j++ {
		switch s[j] {
		case '"', '\'', '`':
			j = quoted(s, j)
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth--; depth < 0 {
				return j
			}
		case ',', ';':
			if depth == 0 {
				return j
			}
		case '\n':
			if before, after := strings.TrimSpace(s[i:j]), strings.TrimSpace(s[j:min(len(s), j+80)]); lines && depth == 0 && before != "" &&
				!strings.ContainsAny(before[len(before)-1:], "+?:&|.=(,") && (after == "" || !strings.ContainsAny(after[:1], "+?:&|.")) {
				return j
			}
		}
	}
	return min(len(s), i+reach)
}

// args: the arguments of the call whose bracket opens at i.
func args(s string, i int) (out []string) {
	for i < len(s) {
		e := end(s, i+1, false)
		if a := strings.TrimSpace(s[i+1 : max(e, i+1)]); a != "" {
			out = append(out, a)
		}
		if i = e; i >= len(s) || s[i] != ',' {
			break
		}
	}
	return out
}

var keyRE = regexp.MustCompile("^(?:async\\s+)?[\"'`]?([\\w$.-]+)[\"'`]?\\s*(:|\\(|$)")

// fields: an object literal's names in order, and what each is set to.
func fields(obj string) (names []string, vals map[string]string) {
	vals = map[string]string{}
	if !strings.HasPrefix(obj, "{") {
		return nil, vals
	}
	for _, a := range args(obj, 0) {
		if m := keyRE.FindStringSubmatchIndex(a); m != nil {
			k := a[m[2]:m[3]]
			names, vals[k] = append(names, k), strings.TrimSpace(a[m[1]:])
			if m[4] == m[5] { // {role} is {role: role}
				vals[k] = k
			}
		}
	}
	return names, vals
}

// plus: the parts of a + b + c.
func plus(s string) (out []string) {
	depth, from := 0, 0
	for j := 0; j < len(s); j++ {
		switch s[j] {
		case '"', '\'', '`':
			j = quoted(s, j)
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case '+':
			if depth == 0 {
				out, from = append(out, strings.TrimSpace(s[from:j])), j+1
			}
		}
	}
	return append(out, strings.TrimSpace(s[from:]))
}

// bare is s with its strings emptied, but for the ${parts} of a template.
func bare(s string) string {
	var b strings.Builder
	for j := 0; j < len(s); j++ {
		if c := s[j]; c == '"' || c == '\'' || c == '`' {
			if e := quoted(s, j); e > j {
				b.WriteByte(c)
				if c == '`' {
					for _, m := range partRE.FindAllStringSubmatch(s[j:e+1], -1) {
						b.WriteString(" " + bare(m[1]) + " ")
					}
				}
				b.WriteByte(c)
				j = e
				continue
			}
		}
		b.WriteByte(s[j])
	}
	return b.String()
}

var (
	partRE = regexp.MustCompile(`\$\{([^{}]*(?:\{[^{}]*\}[^{}]*)*)\}`)
	nameRE = regexp.MustCompile(`[A-Za-z_$][\w$]*`)
)

// ---- names

var (
	chatRE = regexp.MustCompile(`\brole["']?\s*[:=]{1,3}\s*["'\x60]assistant["'\x60]`)
	chat   = map[string]bool{"user": true, "assistant": true, "system": true, "tool": true} // who speaks in a chat, not who may do what
)

func (r *reader) each(kind string, res ...*regexp.Regexp) {
	talks := kind == "role" && chatRE.MatchString(r.code)
	for _, re := range res {
		for _, m := range re.FindAllStringSubmatchIndex(r.code, -1) {
			if v := r.code[m[2]:m[3]]; kind != "role" || !aria[v] && !(talks && chat[v]) {
				r.add(kind, m[2], v)
			}
		}
	}
}

const near = 700 // bytes between a check and the request it stands for

var (
	gateRE   = regexp.MustCompile(`(?i)\bis_?((?:super)?_?admin|staff|superuser|moderator|manager|support|employee)\b`)
	staffRE  = regexp.MustCompile(`(?i)(?:^|[/._-])(admin|staff|back-?office|moderat(?:or|ion)|superuser)(?:[/._-]|s\b|istration|panel|page|$)`) // in a file's name
	moduleRE = regexp.MustCompile(`\},["']?[\w./@-]+["']?:\s*(?:function\b|\()`)                                                                 // a bundle's next file starts
)

// gates finds the requests that stand near a check of the user's role, or in a file named after one. The browser's check protects nothing: does the server repeat it?
func (r *reader) gates() {
	type gate struct {
		pos  int
		role string
	}
	var all []gate
	talks := chatRE.MatchString(r.code)
	for _, re := range append([]*regexp.Regexp{gateRE}, roleREs...) {
		for _, m := range re.FindAllStringSubmatchIndex(r.code, -1) {
			if v := strings.ToLower(r.code[m[2]:m[3]]); !aria[v] && !(talks && chat[v]) && v != "user" {
				all = append(all, gate{m[2], v})
			}
		}
	}
	file := ""
	if m := staffRE.FindStringSubmatch(r.file); m != nil {
		file = strings.ToLower(m[1])
	}
	for i, f := range r.finds {
		best := near
		if f.Kind == "call" {
			r.finds[i].For = file
		}
		for _, g := range all {
			a, b := min(g.pos, f.pos), max(g.pos, f.pos)
			if f.Kind == "call" && b-a < best && !moduleRE.MatchString(r.code[a:b]) {
				best, r.finds[i].For = b-a, g.role
			}
		}
	}
}

const str = "[\"'`]([\\w:.-]{2,60})[\"'`]"

var (
	gqlRE    = regexp.MustCompile(`\b((?:query|mutation|subscription)\s+[A-Za-z_]\w*\s*(?:\([^)]{0,600}\))?)\s*(?:@\w+[^{]{0,80})?\{`)
	childRE  = regexp.MustCompile("\\bpath\\s*:\\s*[\"'`]([\\w:-][\\w:/-]*)[\"'`]\\s*,\\s*(?:component|loadComponent|loadChildren|canActivate|children|element|name|meta)\\b")
	routeRE  = regexp.MustCompile("\\bpath\\s*[:=]\\s*\\{?[\"'`](/[^\"'`\\s]{1,120})[\"'`]")
	roleREs  = []*regexp.Regexp{regexp.MustCompile(`(?i)\brole\w*\s*[!=]==?\s*` + str), regexp.MustCompile(`(?i)(?:roles|permissions|scopes|authorities)\.(?:includes|has|indexOf)\(\s*` + str), regexp.MustCompile(`(?i)\b(?:has|require|check)(?:Any)?(?:Role|Permission|Scope|Authority)s?\(\s*` + str), regexp.MustCompile(`\bcan\(\s*` + str)}
	flagREs  = []*regexp.Regexp{regexp.MustCompile(`(?i)(?:flags?|features?|toggles?|experiments?)\.(?:isEnabled|enabled|get|has|isOn|variation|getTreatment)\(\s*` + str), regexp.MustCompile(`\b(?:isFeatureEnabled|featureEnabled|useFlag|useFeature|useFeatureFlag)\(\s*` + str)}
	aria     = map[string]bool{}
	spacesRE = regexp.MustCompile(`\s+`)
)

func init() {
	for _, a := range strings.Fields(`alert alertdialog application article button cell checkbox combobox dialog document feed figure form grid gridcell group
		heading img link list listbox listitem main menu menubar menuitem menuitemcheckbox menuitemradio navigation none option presentation progressbar radio
		radiogroup region row rowgroup search searchbox separator slider spinbutton status switch tab table tablist tabpanel textbox toolbar tooltip tree treeitem`) {
		aria[a] = true
	}
}

func (r *reader) names() {
	for _, m := range gqlRE.FindAllStringSubmatchIndex(r.code, -1) {
		r.add("graphql", m[2], strings.TrimSpace(spacesRE.ReplaceAllString(strings.ReplaceAll(r.code[m[2]:m[3]], `\n`, " "), " ")))
	}
	r.each("route", routeRE)
	for _, m := range childRE.FindAllStringSubmatchIndex(r.code, -1) { // Angular's and Vue's stand without the slash
		r.add("route", m[2], "/"+r.code[m[2]:m[3]])
	}
	r.each("role", roleREs...)
	r.each("flag", flagREs...)
}

// ---- keys

var knownKeys = []struct {
	name string
	re   *regexp.Regexp
}{
	{"AWS access key", regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{"Google API key (often meant to be public: what it opens decides)", regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}`)},
	{"GitHub token", regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})`)},
	{"Slack token", regexp.MustCompile(`\bxox[abprs]-[0-9A-Za-z-]{20,}`)},
	{"Stripe secret key", regexp.MustCompile(`\b[sr]k_live_[0-9A-Za-z]{20,}`)},
	{"SendGrid key", regexp.MustCompile(`\bSG\.[\w-]{20,}\.[\w-]{40,}`)},
	{"private key", regexp.MustCompile(`-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----`)},
	{"JWT", regexp.MustCompile(`\beyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,}`)},
}

var (
	secretRE = regexp.MustCompile(`(?i)([\w-]*(?:secret|passw(?:or)?d|token|api_?key|private_?key|access_?key)[\w-]*)["']?\s*[:=]\s*["']([^"'\s]{12,200})["']`)
	dummyRE  = regexp.MustCompile(`(?i)your|example|x{4}|change|placeholder|dummy|sample|undefined|[<>{}()]|^[a-z]+(?:[._/:-][a-z0-9]+)*$|^(?:https?:/)?/|^pk_`)
)

func (r *reader) keys() {
	var known []string
	add := func(pos int, name, v string) {
		n := len(r.finds)
		r.add("key", pos, fmt.Sprintf("%s: %s… (%d characters)", name, v[:4], len(v)))
		if len(r.finds) > n { // whoever reads the lead needs the place, not the key
			r.finds[n].Code = strings.ReplaceAll(r.finds[n].Code, v, v[:4]+"…")
		}
	}
	for _, k := range knownKeys {
		for _, m := range k.re.FindAllStringIndex(r.code, -1) {
			known = append(known, r.code[m[0]:m[1]])
			add(m[0], k.name, r.code[m[0]:m[1]])
		}
	}
	for _, m := range secretRE.FindAllStringSubmatchIndex(r.code, -1) {
		v := r.code[m[4]:m[5]]
		if !dummyRE.MatchString(v) && strings.ContainsAny(v, "0123456789") && entropy(v) > 3.2 && !slices.ContainsFunc(known, func(k string) bool { return strings.Contains(v, k) }) {
			add(m[4], r.code[m[2]:m[3]], v)
		}
	}
}

func entropy(s string) (e float64) {
	n := map[rune]float64{}
	for _, c := range s {
		n[c]++
	}
	for _, k := range n {
		p := k / float64(len(s))
		e -= p * math.Log2(p)
	}
	return e
}

// ---- calls

var (
	constRE = regexp.MustCompile("([A-Za-z_$][\\w$]*)\\s*([:=])\\s*[\"'`]((?:https?:/)?/[^\"'`\\s<>]{0,200})[\"'`]")
	fetchRE = regexp.MustCompile(`(?:^|[^\w$.]|(?:\b(?:window|self|globalThis|jQuery|axios)|\$)\.)(fetch|\$fetch|ofetch|axios|ky|got|\$http|request|ajax|useFetch|useSWR)\s*(?:<[^>()]{0,80}>+)?\(`)
	verbRE  = regexp.MustCompile(`([\w$)\]]+)\.(get|getJSON|post|put|patch|delete|del|head)\s*(?:<[^()]{0,80}>+)?\(\s*["'` + "`" + `A-Za-z_$]`)
	openRE  = regexp.MustCompile(`\.(open)\(\s*["'](?:GET|POST|PUT|PATCH|DELETE|HEAD)["']\s*,`)
	liveRE  = regexp.MustCompile(`\bnew\s+(?:window\.)?(WebSocket|EventSource)\(`)
	anyRE   = regexp.MustCompile("[\\w$)\\]](\\()\\s*[\"'`]/")
	builtRE = regexp.MustCompile("([A-Za-z_$][\\w$]*)\\s*=\\s*(?:(?:[\\w$]+\\.)*([\\w$]+)\\s*\\+\\s*[\"'`]|`\\$\\{(?:[\\w$]+\\.)*([\\w$]+)\\})(/[\\w./-]*)[\"'`]\\s*[;,}\\n]")
	notWeb  = regexp.MustCompile(`(?i)(params|headers|map|cache|store|storage|registry|cookies)$`)
	webby   = regexp.MustCompile(`(?i)axios|http|api|client|request|rest|ajax|^\$`)
	fileRE  = regexp.MustCompile(`(?i)\.(?:css|map|png|jpe?g|svg|gif|ico|woff2?|ttf|mp[34]|webp|m?js)(?:\?.*)?$`)
	holeRE  = regexp.MustCompile(`\{[^{}]*\}`)
	letters = regexp.MustCompile(`[A-Za-z]{2}`)
)

func (r *reader) calls() {
	for _, m := range constRE.FindAllStringSubmatchIndex(r.code, -1) {
		n := r.code[m[2]:m[3]]
		if r.code[m[4]] == ':' {
			n = "." + n
		}
		r.consts[n] = append(r.consts[n], def{m[0], r.code[m[6]:m[7]]})
	}
	for _, m := range builtRE.FindAllStringSubmatch(r.code, -1) { // host = this.server + "/rest/admin"
		i := strings.Index(r.code, m[0])
		r.consts[m[1]] = append(r.consts[m[1]], def{i, "{" + m[2] + m[3] + "}" + m[4]})
	}
	for n := range r.consts {
		sort.SliceStable(r.consts[n], func(i, j int) bool { return r.consts[n][i].pos < r.consts[n][j].pos })
	}
	for _, m := range fetchRE.FindAllStringSubmatchIndex(r.code, -1) {
		r.call(m[2], "", args(r.code, m[1]-1), true)
	}
	for _, m := range verbRE.FindAllStringSubmatchIndex(r.code, -1) {
		on, verb := r.code[m[2]:m[3]], strings.ToUpper(r.code[m[4]:m[5]])
		if verb = strings.TrimSuffix(verb, "JSON"); verb == "DEL" {
			verb = "DELETE"
		}
		if !notWeb.MatchString(on) {
			r.call(m[2], verb, args(r.code, m[5]+strings.IndexByte(r.code[m[5]:], '(')), webby.MatchString(on))
		}
	}
	for _, m := range openRE.FindAllStringSubmatchIndex(r.code, -1) {
		if a := args(r.code, m[3]); len(a) > 1 {
			r.call(m[2], strings.Trim(a[0], `"'`), a[1:2], true)
		}
	}
	for _, m := range liveRE.FindAllStringSubmatchIndex(r.code, -1) {
		r.call(m[0], map[string]string{"WebSocket": "WS", "EventSource": "GET"}[r.code[m[2]:m[3]]], args(r.code, m[1]-1), true)
	}
	for _, m := range anyRE.FindAllStringSubmatchIndex(r.code, -1) { // the app's own wrapper: n("/api/x", {method: "POST"})
		if a := args(r.code, m[2]); len(a) > 1 {
			if _, v := fields(a[1]); v["method"] != "" {
				r.call(m[2], "", a, false)
			}
		}
	}
}

// call notes one request. web: the caller is surely one that sends requests, so "users/list" is an address too.
func (r *reader) call(pos int, verb string, a []string, web bool) {
	if len(a) == 0 {
		return
	}
	at, opts := a[0], ""
	if len(a) > 1 {
		opts = a[1]
	}
	if strings.HasPrefix(at, "{") {
		_, v := fields(at)
		opts, at = at, v["url"]
	}
	u := r.address(at, pos)
	hard := holeRE.ReplaceAllString(u, "")
	if !strings.Contains(u, "/") || strings.ContainsAny(u, " <>\n") || !letters.MatchString(hard) || fileRE.MatchString(u) || !web && !strings.HasPrefix(u, "/") && !strings.HasPrefix(u, "http") {
		return
	}
	names, v := fields(opts)
	body, query := v["body"], v["params"]
	if body == "" {
		body = v["data"]
	}
	if verb == "POST" || verb == "PUT" || verb == "PATCH" {
		body = opts // axios.post(address, body)
	}
	if verb == "" {
		if verb = strings.ToUpper(strings.Trim(v["method"]+v["type"], "\"'`")); !slices.Contains([]string{"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"}, verb) {
			verb = "GET"
			if body != "" || slices.Contains(names, "body") {
				verb = "POST"
			}
		}
	}
	if strings.HasPrefix(body, "JSON.stringify(") {
		if a := args(body, len("JSON.stringify")); len(a) > 0 {
			body = a[0]
		}
	}
	text := verb + " " + u
	if n, _ := fields(body); len(n) > 0 {
		text += "  body: " + strings.Join(n, ", ")
	}
	if n, _ := fields(query); len(n) > 0 {
		text += "  query: " + strings.Join(n, ", ")
	}
	r.add("call", pos, text)
}

// address: "/api/orders/" + order.id is /api/orders/{id}.
func (r *reader) address(expr string, pos int) string {
	var b strings.Builder
	hole := func(p string) {
		if n := nameRE.FindAllString(bare(p), -1); len(n) > 0 {
			b.WriteString("{" + n[len(n)-1] + "}")
		}
	}
	for _, p := range plus(expr) {
		if p == "" {
			continue
		}
		if e := quoted(p, 0); strings.ContainsAny(p[:1], "\"'`") && e > 0 {
			text := p[1:e]
			if p[0] == '`' {
				from := 0
				for _, m := range partRE.FindAllStringSubmatchIndex(text, -1) {
					b.WriteString(text[from:m[0]])
					if v := r.kept(text[m[2]:m[3]], pos); v != "" {
						b.WriteString(v)
					} else {
						hole(text[m[2]:m[3]])
					}
					from = m[1]
				}
				text = text[from:]
			}
			b.WriteString(text)
			for p = p[e+1:]; strings.HasPrefix(p, ".concat("); { // what older compilers make of a template
				a := args(p, len(".concat"))
				b.WriteString(r.address(strings.Join(a, "+"), pos))
				i := len(".concat")
				for i < len(p) && p[i] != ')' {
					i = end(p, i+1, false)
				}
				p = p[min(len(p), i+1):]
			}
		} else if v := r.kept(p, pos); v != "" {
			b.WriteString(v)
		} else {
			hole(p)
		}
	}
	u := b.String()
	if i := strings.Index(u, "://"); i >= 0 {
		return u[:i+3] + strings.ReplaceAll(u[i+3:], "//", "/")
	}
	return strings.ReplaceAll(u, "//", "/")
}

// kept: the address in the name p, when it is clear which one.
func (r *reader) kept(p string, pos int) string {
	n := nameRE.FindAllString(p, -1)
	if len(n) == 0 || strings.ContainsAny(p, "([?") {
		return ""
	}
	ds := r.consts[n[len(n)-1]]
	if strings.Contains(p, ".") {
		ds = append(slices.Clone(ds), r.consts["."+n[len(n)-1]]...)
	}
	last := ""
	for _, d := range ds {
		if d.pos < pos && pos-d.pos < 1500 {
			last = d.from
		}
	}
	if last == "" && len(ds) > 0 && len(n[len(n)-1]) > 2 && !slices.ContainsFunc(ds, func(d def) bool { return d.from != ds[0].from }) {
		return ds[0].from
	}
	return last
}

// ---- what an attacker can choose

const inAddress = "the page's address"

var (
	sourceRE = regexp.MustCompile(`\blocation\.(hash|search|href)\b|\bdocument\.(URL|documentURI|referrer)\b|\bwindow\.(name)\b|\bURL\(\s*(?:window\.|document\.)?(location)\s*\)|\b(useSearchParams)\(|\brouter?\.(query)\b|\.(queryParams)\.\w|\.(queryParamMap)\b|\b(?:get|read|parse)(?:Query|Url|URL)(Param|Var|String)\w*\(`)
	paramRE  = regexp.MustCompile("(?:\\.get\\(\\s*|\\(\\s*)[\"'`]([\\w.-]{1,40})[\"'`]|\\.query(?:Params)?\\.([\\w$]+)")
	subRE    = regexp.MustCompile(`\.(?:queryParams|queryParamMap)(?:\.pipe\([^;{}]{0,200}\))?\.subscribe\(\s*(?:function\s*)?\(?\s*([\w$]+)\s*\)?\s*(?:=>|\{)`)
	fieldRE  = regexp.MustCompile(`^\.([A-Za-z_$][\w$]*)(?:[^\w$(]|$)`)
	cleanRE  = regexp.MustCompile(`(?i)sanitiz|escape|encodeURI|DOMPurify|\bNumber\(|parseInt|parseFloat|\bString\(\s*\d`)
	setRE    = regexp.MustCompile(`([A-Za-z_$][\w$]*)\s*=[^=>]`)
	takeRE   = regexp.MustCompile(`(?:\{([^{}=]{1,300})\}|\[\s*([\w$]+)[^\]=]{0,80}\])\s*=[^=>]`)
	paramsRE = regexp.MustCompile(`(?:function[^(){}]{0,60}|\)\s*\{|[{,;}]\s*[\w$]+)?\(([\w$,\s{}=.:]{1,300})\)\s*(?:=>|\{)|([A-Za-z_$][\w$]*)\s*=>`)
	ctrlRE   = regexp.MustCompile(`\b(?:if|while|for|switch|catch|with)\s*$`)
)

// follow notes each assignment, and whether an attacker chooses what is assigned.
func (r *reader) follow() {
	type set struct {
		pos, expr int
		name, key string
	}
	var sets []set
	for _, m := range setRE.FindAllStringSubmatchIndex(r.code, -1) {
		if m[2] == 0 || !strings.ContainsAny(r.code[m[2]-1:m[2]], ".-") {
			sets = append(sets, set{m[0], m[1] - 1, r.code[m[2]:m[3]], ""})
		}
	}
	for _, m := range takeRE.FindAllStringSubmatchIndex(r.code, -1) {
		if m[4] >= 0 {
			sets = append(sets, set{m[0], m[1] - 1, r.code[m[4]:m[5]], ""})
			continue
		}
		for _, f := range strings.Split(r.code[m[2]:m[3]], ",") {
			if n := nameRE.FindAllString(f, -1); len(n) > 0 {
				sets = append(sets, set{m[0], m[1] - 1, n[len(n)-1], n[0]})
			}
		}
	}
	for _, m := range paramsRE.FindAllStringSubmatchIndex(r.code, -1) { // a function's own names hide those outside
		list := ""
		if m[2] >= 0 && !ctrlRE.MatchString(r.code[max(0, m[2]-12):m[2]-1]) {
			list = r.code[m[2]:m[3]]
		} else if m[4] >= 0 {
			list = r.code[m[4]:m[5]]
		}
		for _, n := range nameRE.FindAllString(list, -1) {
			sets = append(sets, set{m[0], -1, n, ""})
		}
	}
	r.messages()
	for _, m := range subRE.FindAllStringSubmatchIndex(r.code, -1) {
		n := r.code[m[2]:m[3]]
		r.defs[n] = append(r.defs[n], def{m[1], inAddress})
		sort.SliceStable(r.defs[n], func(i, j int) bool { return r.defs[n][i].pos < r.defs[n][j].pos })
	}
	sort.SliceStable(sets, func(i, j int) bool { return sets[i].pos < sets[j].pos })
	for _, s := range sets {
		from := ""
		if s.expr >= 0 {
			x := r.code[s.expr:end(r.code, s.expr, true)]
			if from = r.chosen(x, s.expr); from != "" && s.key != "" {
				from = `the address parameter "` + s.key + `"`
			}
		}
		ds := r.defs[s.name] // those of messages stand here already, some further on
		i := sort.Search(len(ds), func(i int) bool { return ds[i].pos > s.pos })
		r.defs[s.name] = slices.Insert(ds, i, def{s.pos, from})
	}
}

// chosen: where in x something comes from that an attacker can choose; "" when he can't.
func (r *reader) chosen(x string, pos int) string {
	if cleanRE.MatchString(x) || strings.Contains(x, "=>") || strings.Contains(x, "function") {
		return ""
	}
	b := bare(x)
	from := ""
	if m := sourceRE.FindString(b); m != "" {
		switch {
		case strings.HasSuffix(m, ".hash"):
			from = "the part after # in the address"
		case strings.HasSuffix(m, ".referrer"):
			from = "document.referrer"
		case strings.HasSuffix(m, ".name"):
			from = "window.name"
		default:
			from = inAddress
		}
	}
	for _, m := range nameRE.FindAllStringIndex(b, -1) {
		if from != "" {
			break
		}
		if m[0] > 0 && b[m[0]-1] == '.' || strings.HasPrefix(strings.TrimSpace(b[m[1]:]), ":") && !strings.Contains(b[:m[0]], "?") {
			continue
		}
		if from = r.at(b[m[0]:m[1]], pos); from == inAddress {
			if f := fieldRE.FindStringSubmatch(b[m[1]:]); f != nil {
				return `the address parameter "` + f[1] + `"`
			}
		}
	}
	if m := paramRE.FindStringSubmatch(x); from == inAddress && m != nil {
		from = `the address parameter "` + m[1] + m[2] + `"`
	}
	return from
}

// at: where the value of name comes from at pos, by its last assignment before.
func (r *reader) at(name string, pos int) string {
	ds := r.defs[name]
	i := sort.Search(len(ds), func(i int) bool { return ds[i].pos >= pos }) - 1
	if i < 0 || len(name) <= 2 && pos-ds[i].pos > 3000 { // minified code uses each short name everywhere
		return ""
	}
	return ds[i].from
}

var (
	listenRE = regexp.MustCompile(`(?:^|[^\w$.]|\b(?:window|self|globalThis|top|parent)\.)(addEventListener)\(\s*["']message["']\s*,`)
	onmsgRE  = regexp.MustCompile(`\b(?:window|self|globalThis)\.onmessage\s*=[^=]`)
	headRE   = regexp.MustCompile(`^(?:async\s*)?(?:function\s*[\w$]*\s*)?\(?\s*(?:\{([^}]*)\}|([\w$]+))`)
	weakRE   = regexp.MustCompile(`\borigin\s*\)?\.(indexOf|includes|startsWith|endsWith|match|search)\(|/\.(test)\([^)]*\borigin\b`)
	originRE = regexp.MustCompile(`\borigin\b`)
	posts    = regexp.MustCompile(`\.postMessage\(`)
	privRE   = regexp.MustCompile(`(?i)\b\w*(?:token|secret|passw|session|jwt|credential|api_?key)\w*`)
)

const message = "a message from any site"

// messages: listeners that take what any window sends, and secrets sent to any window.
func (r *reader) messages() {
	check := func(pos, at int, h string) {
		if name := strings.TrimSuffix(h, ".bind(this)"); !strings.ContainsAny(h, "{=") {
			n := nameRE.FindAllString(name, -1)
			if len(n) == 0 {
				return
			}
			q := regexp.QuoteMeta(n[len(n)-1])
			m := regexp.MustCompile(`(?:function\s+|\b)` + q + `\s*(?:[:=]\s*(?:async\s*)?(?:function\s*[\w$]*\s*)?)?(\(?\s*(?:\{[^}]*\}|[\w$]+)[^(){}]{0,60}\)?\s*(?:=>\s*)?\{)`).FindStringSubmatchIndex(r.code)
			if m == nil {
				r.add("sink", pos, "messages from other windows go to "+n[len(n)-1]+", which stands elsewhere: does it check the origin?")
				return
			}
			at = m[2]
			h = r.code[at:min(len(r.code), end(r.code, m[3], false)+1)]
		}
		m := headRE.FindStringSubmatch(h)
		if m == nil || !strings.Contains(h, "data") {
			return
		}
		weak := weakRE.FindStringSubmatch(h)
		switch {
		case weak != nil:
			r.add("sink", pos, "messages from other windows are taken after a loose check of the origin ("+weak[1]+weak[2]+"): a site whose name fits passes")
		case originRE.MatchString(bare(h)):
			return
		default:
			r.add("sink", pos, "takes "+message+": no check of the origin")
		}
		for _, n := range nameRE.FindAllString(m[1]+" "+m[2], -1) {
			r.defs[n] = append(r.defs[n], def{at + strings.IndexAny(h, "{>") + 1, message})
			sort.SliceStable(r.defs[n], func(i, j int) bool { return r.defs[n][i].pos < r.defs[n][j].pos })
		}
	}
	for _, m := range listenRE.FindAllStringSubmatchIndex(r.code, -1) {
		check(m[2], m[1], strings.TrimSpace(r.code[m[1]:end(r.code, m[1], false)]))
	}
	for _, m := range onmsgRE.FindAllStringIndex(r.code, -1) {
		check(m[0], m[1]-1, strings.TrimSpace(r.code[m[1]-1:end(r.code, m[1]-1, true)]))
	}
	for _, m := range posts.FindAllStringIndex(r.code, -1) {
		if a := args(r.code, m[1]-1); len(a) > 1 && strings.Trim(a[1], "\"'`") == "*" {
			if s := privRE.FindString(bare(a[0])); s != "" {
				r.add("sink", m[0]+1, "postMessage sends "+s+` to "*": any site that frames or opened this page can read it`)
			}
		}
	}
}

// ---- where it ends up

var (
	htmlSet  = regexp.MustCompile(`(?:\.(?:innerHTML|outerHTML|srcdoc)|\[\s*["'` + "`" + `](?:innerHTML|outerHTML|srcdoc)["'` + "`" + `]\s*\])\s*\+?=[^=]|\b__html\s*:.`)
	htmlCall = regexp.MustCompile(`\.insertAdjacentHTML\(|\bdocument(?:\.write(?:ln)?|\[\s*["']write(?:ln)?["']\s*\])\(|\.createContextualFragment\(|\bbypassSecurityTrust\w+\(|\bunsafeHTML\(|\.(?:html|parseHTML)\(`)
	// colonSet: an object field a framework puts into the page as HTML: React's
	// dangerouslySetInnerHTML, Vue's compiled domProps, Object.assign(el, {innerHTML: x}).
	colonSet = regexp.MustCompile(`\b(?:dangerouslySetInnerHTML|innerHTML|outerHTML|srcdoc|srcDoc)\s*:\s*`)
	// tmplSet: template syntax that puts a value into the page as HTML, with the
	// expression in one of the capture groups: Vue v-html, Angular [innerHTML]
	// and bind-innerHTML, Svelte {@html}, Handlebars/Ember triple-stache, and
	// Vue's compiled vHtml directive.
	tmplSet = regexp.MustCompile(`\bv-html\s*=\s*(?:"([^"]+)"|'([^']+)')|\[(?:innerHTML|srcdoc)\]\s*=\s*(?:"([^"]+)"|'([^']+)')|\bbind-(?:innerHTML|srcdoc)\s*=\s*(?:"([^"]+)"|'([^']+)')|\{@html\s+([^}]+)\}|\{\{\{\s*([^}]+)\}\}\}|\[\s*_?vHtml\s*,\s*([^\]]+)\]`)
	// jsxAttr: a JSX attribute set from an expression. srcDoc is HTML; the rest
	// are addresses a javascript: value can abuse.
	jsxAttr  = regexp.MustCompile(`\b(srcDoc|srcdoc|href|src|action|formAction)\s*=\s*\{([^}]+)\}`)
	jqCall   = regexp.MustCompile(`\.(?:append|prepend|after|before|replaceWith|appendTo|prependTo|insertAfter|insertBefore|wrap|wrapAll|wrapInner)\(`)
	attrCall = regexp.MustCompile(`(?:^|[^\w$])\.?(setAttribute|setAttributeNS|setProperty|ɵɵproperty|ɵɵdomProperty)\(`)
	parseDoc = regexp.MustCompile(`\.parseFromString\(`)
	addrSet  = regexp.MustCompile(`(?:\.(?:href|src|action|formAction|poster)|\[\s*["'` + "`" + `](?:href|src|action|formAction|poster)["'` + "`" + `]\s*\])\s*\+?=[^=]`)
	dataSet  = regexp.MustCompile(`(?i)\b[\w$]*(?:object|embed)[\w$]*\.data\s*\+?=[^=]`)
	codeCall = regexp.MustCompile(`(?:^|[^.\w$]|\bwindow\.)(eval|Function|setTimeout|setInterval)\(`)
	goSet    = regexp.MustCompile(`\blocation(?:\.href)?\s*=[^=]`)
	goCall   = regexp.MustCompile(`\blocation\.(?:assign|replace)\(|\bwindow\.open\(`)
	sameRE   = regexp.MustCompile(`\.(?:origin|host|hostname)\s*[!=]==?|[!=]==?\s*[\w$.]*\.(?:origin|host|hostname)\b`)
)

func (r *reader) sinks() {
	put := func(pos, at int, x, what, shape string) {
		if from := r.chosen(x, at); from != "" {
			r.sink(pos, from, what, shape)
		}
	}
	for _, m := range htmlSet.FindAllStringIndex(r.code, -1) {
		put(m[0], m[1]-1, r.code[m[1]-1:end(r.code, m[1]-1, true)], "is put into the page as HTML", "<img src=x onerror={{osm}}>")
	}
	for _, m := range colonSet.FindAllStringIndex(r.code, -1) {
		put(m[0], m[1], r.code[m[1]:end(r.code, m[1], true)], "is put into the page as HTML", "<img src=x onerror={{osm}}>")
	}
	for _, m := range tmplSet.FindAllStringSubmatchIndex(r.code, -1) {
		for g := 2; g < len(m); g += 2 {
			if m[g] >= 0 {
				put(m[0], m[g], r.code[m[g]:m[g+1]], "is put into the page as HTML", "<img src=x onerror={{osm}}>")
			}
		}
	}
	for _, m := range jsxAttr.FindAllStringSubmatchIndex(r.code, -1) {
		what, shape := "is set as an address: a javascript: value runs, another site's opens", "javascript:{{osm}}"
		if strings.EqualFold(r.code[m[2]:m[3]], "srcdoc") {
			what, shape = "is put into the page as HTML", "<img src=x onerror={{osm}}>"
		}
		put(m[0], m[4], r.code[m[4]:m[5]], what, shape)
	}
	for _, m := range htmlCall.FindAllStringIndex(r.code, -1) {
		shape := "<img src=x onerror={{osm}}>"
		if strings.Contains(r.code[m[0]:m[1]], "document.write") {
			shape = "</script><svg onload={{osm}}>"
		}
		put(m[0], m[1], strings.Join(args(r.code, m[1]-1), "+"), "is put into the page as HTML", shape)
	}
	for _, m := range jqCall.FindAllStringIndex(r.code, -1) {
		// jQuery/Zepto parse a string argument as HTML; a text node is safe.
		if a := args(r.code, m[1]-1); len(a) > 0 && !strings.Contains(a[0], "createTextNode(") {
			put(m[0], m[1], strings.Join(a, "+"), "is put into the page as HTML", "<img src=x onerror={{osm}}>")
		}
	}
	for _, m := range parseDoc.FindAllStringIndex(r.code, -1) {
		if a := args(r.code, m[1]-1); len(a) > 1 && strings.Contains(a[1], "text/html") {
			put(m[0], m[1], a[0], "is parsed as an HTML document", "<img src=x onerror={{osm}}>")
		}
	}
	for _, m := range attrCall.FindAllStringSubmatchIndex(r.code, -1) {
		a := args(r.code, m[1]-1)
		nameAt, valAt := 0, 1 // setAttribute(name, value); NS and renderer forms carry one more first
		if fn := r.code[m[2]:m[3]]; fn == "setAttributeNS" || fn == "setProperty" {
			nameAt, valAt = 1, 2
		}
		if len(a) <= valAt {
			continue
		}
		name := strings.ToLower(strings.Trim(a[nameAt], "\"'` "))
		switch {
		case strings.HasPrefix(name, "on"):
			put(m[0], m[1], a[valAt], "runs as code", "{{osm}}")
		case name == "innerhtml" || name == "outerhtml" || name == "srcdoc":
			put(m[0], m[1], a[valAt], "is put into the page as HTML", "<img src=x onerror={{osm}}>")
		case slices.Contains([]string{"href", "src", "action", "formaction", "xlink:href", "data", "poster", "background", "cite", "longdesc"}, name):
			put(m[0], m[1], a[valAt], "is set as an address: a javascript: value runs, another site's opens", "javascript:{{osm}}")
		case !strings.ContainsAny(a[nameAt], "\"'`"):
			// The attribute name itself is chosen: it could be onclick or href.
			put(m[0], m[1], a[nameAt], "chooses an attribute name, so it can set onclick or href", "")
		}
	}
	for _, m := range addrSet.FindAllStringIndex(r.code, -1) {
		if strings.HasSuffix(strings.TrimSpace(r.code[max(0, m[0]-30):m[0]]), "location") {
			continue // location.href is the redirect lead below
		}
		put(m[0], m[1]-1, r.code[m[1]-1:end(r.code, m[1]-1, true)], "is set as an address: a javascript: value runs, another site's opens", "javascript:{{osm}}")
	}
	for _, m := range dataSet.FindAllStringIndex(r.code, -1) {
		put(m[0], m[1]-1, r.code[m[1]-1:end(r.code, m[1]-1, true)], "is set as an address: a javascript: value runs, another site's opens", "javascript:{{osm}}")
	}
	for _, m := range codeCall.FindAllStringSubmatchIndex(r.code, -1) {
		if a := args(r.code, m[1]-1); len(a) > 0 {
			put(m[2], m[1], a[0], "runs as code", "{{osm}}")
		}
	}
	for _, m := range goSet.FindAllStringIndex(r.code, -1) {
		r.goes(m[0], m[1]-1, r.code[m[1]-1:end(r.code, m[1]-1, true)])
	}
	for _, m := range goCall.FindAllStringIndex(r.code, -1) {
		if a := args(r.code, m[1]-1); len(a) > 0 {
			r.goes(m[0], m[1], a[0])
		}
	}
	r.proto()
}

var (
	// Deep merge/extend helpers: a __proto__ or constructor.prototype key in a chosen source walks into Object.prototype.
	mergeRE      = regexp.MustCompile(`(?:\b_|\blodash|\bdeepmerge|\bmergeDeep|\bdeepExtend|\bassignDeep|\bdeepAssign)\s*\.\s*(merge|mergeWith|defaultsDeep|extend|assign)\s*\(|\b(deepmerge|mergeDeep|deepExtend|assignDeep|deepAssign|defaultsDeep)\s*\(|(?:^|[^\w$.])(merge|extend)\s*\(`)
	extendRE     = regexp.MustCompile(`(?:\$|jQuery)\s*\.\s*extend\s*\(`)
	setRE2       = regexp.MustCompile(`(?:\b_|\blodash)\s*\.\s*(set|setWith)\s*\(|\b(setWith)\s*\(`)
	assignRE     = regexp.MustCompile(`\bObject\s*\.\s*assign\s*\(`)
	bracketRE    = regexp.MustCompile(`\[([^\[\]]{1,120})\]\s*(?:\[[^\[\]]{1,120}\]\s*)?\+?=[^=>]`)
	protoGuardRE = regexp.MustCompile(`["'\x60]__proto__["'\x60]|["'\x60]constructor["'\x60]\s*\)?\s*(?:===|!==|==|!=|\.includes|\.indexOf)|delete\s+[\w$.]+\[?["'\x60]?__proto__`)
)

// proto: chosen data deep-merged, path-set, or used as a key, where a __proto__ key can pollute every object.
func (r *reader) proto() {
	guarded := func(pos int) bool {
		return protoGuardRE.MatchString(r.code[max(0, pos-500):pos])
	}
	lead := func(pos int, from, how string) {
		if from != "" && !guarded(pos) {
			r.add("sink", pos, from+" is "+how+": a __proto__ or constructor.prototype key can pollute Object.prototype for every object (prototype pollution)")
		}
	}
	// sources are the arguments after the target; for $.extend(true, target, source) only the deep form counts.
	for _, m := range mergeRE.FindAllStringIndex(r.code, -1) {
		a := args(r.code, m[1]-1)
		for _, src := range a[min(1, len(a)):] {
			lead(m[0], r.chosen(src, m[1]), "deep-merged")
		}
	}
	for _, m := range extendRE.FindAllStringIndex(r.code, -1) {
		a := args(r.code, m[1]-1)
		if len(a) > 2 && strings.TrimSpace(a[0]) == "true" {
			for _, src := range a[2:] {
				lead(m[0], r.chosen(src, m[1]), "deep-merged with $.extend(true, …)")
			}
		}
	}
	for _, m := range setRE2.FindAllStringIndex(r.code, -1) {
		if a := args(r.code, m[1]-1); len(a) > 1 {
			lead(m[0], r.chosen(a[1], m[1]), "used as the path of a set")
		}
	}
	for _, m := range assignRE.FindAllStringIndex(r.code, -1) {
		a := args(r.code, m[1]-1)
		for _, src := range a[min(1, len(a)):] {
			if strings.Contains(src, "JSON.parse(") {
				lead(m[0], r.chosen(src, m[1]), "parsed and Object.assign-ed")
			}
		}
	}
	for _, m := range bracketRE.FindAllStringSubmatchIndex(r.code, -1) {
		key := r.code[m[2]:m[3]]
		if strings.ContainsAny(key, "\"'`") && !strings.Contains(key, "+") && !strings.Contains(key, "${") {
			continue // a fixed key: obj["x"] = …
		}
		lead(m[0], r.chosen(key, m[0]), "used as an object key") // at the bracket: follow() reads cfg[k] = as destructuring k
	}
}

// goes: a page that opens an address somebody else chose. Only its start decides which site that is.
func (r *reader) goes(pos, at int, x string) {
	x = plus(strings.TrimSpace(x))[0]
	if strings.HasPrefix(x, "`") {
		m := partRE.FindStringSubmatchIndex(x)
		if m == nil || m[0] != 1 {
			return
		}
		x = x[m[2]:m[3]]
	}
	from := r.chosen(x, at)
	if from == "" || from == inAddress { // its own address: a reload
		return
	}
	name := regexp.QuoteMeta(nameRE.FindString(x))
	before := r.code[max(0, pos-400):pos]
	if regexp.MustCompile(`\.(?:includes|has|indexOf)\(\s*`+name+`\b`).MatchString(before) || sameRE.MatchString(before) {
		return
	}
	text := "the page goes to an address taken from " + from
	if m := regexp.MustCompile(`\b` + name + `\.(startsWith|includes|indexOf|match|endsWith)\(\s*([^)]{0,60})\)|/\.(test)\(\s*` + name + `\b`).FindStringSubmatch(before); m != nil {
		text += ", checked only with " + m[1] + m[3] + "(" + m[2] + ")"
		if m[1] == "startsWith" && strings.Trim(m[2], "\"'`") == "/" {
			text += ": //another.site passes"
		}
	}
	if i := r.add("sink", pos, text); i >= 0 {
		if m := paramNameRE.FindStringSubmatch(from); m != nil {
			r.finds[i].Param, r.finds[i].Try = m[1], "javascript:{{osm}}"
		} else if strings.Contains(from, "after #") {
			r.finds[i].Hash, r.finds[i].Try = true, "javascript:{{osm}}"
		}
	}
}
