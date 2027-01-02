package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"osm/internal/evidence"
	"osm/internal/scope"
)

// Account is one of the user's test accounts on the target. The model sees its name, never its headers or private
// values: the engine adds the login, and proves an access bug by finding a private value where it must not be.
type Account struct {
	Headers map[string]string `json:"headers"`           // its login, e.g. Cookie or Authorization
	Private []string          `json:"private,omitempty"` // values only this account may see
	Scope   string            `json:"scope,omitempty"`   // the scope it was added under: its login goes nowhere else
	Renew   string            `json:"renew,omitempty"`   // the user's command that prints a new login header, for when this one expires
	Login   *Login            `json:"login,omitempty"`   // a stored login osm replays itself when this one expires

	name string // set by login
}

// Login is how osm logs an account in again by itself: one POST the user described once, with the credentials only
// the engine knows. Body holds {{user}} and {{pass}} where they go (a refresh token can stand in for pass). Token
// names the JSON field that holds the new token ("data.access_token"); empty takes the answer's cookies instead.
type Login struct {
	URL    string `json:"url"`
	Body   string `json:"body"`
	User   string `json:"user,omitempty"`
	Pass   string `json:"pass,omitempty"`
	Token  string `json:"token,omitempty"`
	Header string `json:"header,omitempty"` // header the token goes in; default Authorization
	Value  string `json:"value,omitempty"`  // its value with {{token}} in it; default "Bearer {{token}}"
}

const (
	anonymous  = "anonymous" // request_as without a login
	minPrivate = 6           // shorter values turn up in any page
)

var (
	headerName  = regexp.MustCompile(`^[A-Za-z0-9-]+$`)
	accountName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)
)

// CheckAccount says what is wrong with an account, nil when it can be used.
func CheckAccount(name string, a Account) error {
	if !accountName.MatchString(name) || name == anonymous || name == everyone {
		return fmt.Errorf("account name %q: use letters, digits, - and _ (not %q or %q)", name, anonymous, everyone)
	}
	if len(a.Headers) == 0 {
		return fmt.Errorf("account %s has no login header", name)
	}
	for k, v := range a.Headers {
		if err := CheckHeader(k, v); err != nil {
			return fmt.Errorf("account %s: %v", name, err)
		}
	}
	for _, p := range a.Private {
		if len(p) < minPrivate {
			return fmt.Errorf("account %s: private value %q is too short (%d characters or more)", name, p, minPrivate)
		}
	}
	if a.Login != nil {
		if err := checkLogin(a); err != nil {
			return fmt.Errorf("account %s: %v", name, err)
		}
	}
	return nil
}

var tokenPath = regexp.MustCompile(`^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$`)

// checkLogin: a stored login osm may replay. Its address stays inside the account's scope, like its headers.
func checkLogin(a Account) error {
	l := a.Login
	u, err := url.Parse(l.URL)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" || u.User != nil || strings.ContainsAny(l.URL, " \\\r\n\t") {
		return errors.New("login url is not a plain http(s) URL")
	}
	if a.Scope != "" {
		sc, err := scope.Parse(a.Scope)
		if err == nil {
			err = sc.CheckURL(l.URL)
		}
		if err != nil {
			return errors.New("login url is outside the account's scope (" + a.Scope + ")")
		}
	}
	switch {
	case !strings.Contains(l.Body, "{{user}}") && !strings.Contains(l.Body, "{{pass}}"):
		return errors.New("login body holds neither {{user}} nor {{pass}}")
	case strings.Contains(l.Body, "{{user}}") && l.User == "":
		return errors.New("login body asks for {{user}} but no user is stored")
	case strings.Contains(l.Body, "{{pass}}") && l.Pass == "":
		return errors.New("login body asks for {{pass}} but no password is stored")
	case l.Token != "" && !tokenPath.MatchString(l.Token):
		return fmt.Errorf("login token field %q: use a field name, dots for nesting", l.Token)
	case l.Header != "" && !headerName.MatchString(l.Header):
		return fmt.Errorf("bad login header %q", l.Header)
	case l.Value != "" && !strings.Contains(l.Value, "{{token}}"):
		return errors.New("login value holds no {{token}}")
	}
	return nil
}

func CheckHeader(name, value string) error {
	if !headerName.MatchString(name) || strings.TrimSpace(value) == "" || strings.ContainsAny(value, "\r\n\x00") {
		return fmt.Errorf("bad header %q", name)
	}
	return nil
}

func (t *Tools) accountNames() []string {
	if t.Extra == nil {
		return nil
	}
	return sortedNames(t.Extra.Accounts)
}

func (t *Tools) accountSchemas() []string {
	names := t.accountNames()
	switch {
	case t.Box.Net && len(names) == 0 && t.Extra.Look:
		return append(crawlSchema(anonymous), `{"type": "function", "function": {"name": "request_as", "description": "Send a GET request. On a page, osm also lists the addresses in its scripts. url may be a list of up to 40 addresses with spaces between them, the first one whole, the others just paths: ask for many in one call.`+t.commonHow()+`", "parameters": {"type": "object", "properties": {"account": {"type": "string", "enum": ["anonymous"]}, "method": {"type": "string", "enum": ["GET"]}, "url": {"type": "string"}}, "required": ["account", "method", "url"]}}}`)
	case !t.Box.Net || len(names) == 0:
		return nil
	}
	list := strings.Join(names, ", ") // accountName keeps these safe inside JSON
	s := []string{
		`{"type": "function", "function": {"name": "request_as", "description": "Send an HTTP request logged in as a test account (` + list + `), as anonymous, or as all: every account and anonymous at once, compared (GET). url may be a list of up to 40 addresses with spaces between them, the first one whole, the others just paths (GET): ask for many in one call. One number range in the url tries many ids: /orders/{1-20}.` + t.commonHow() + ` The login is added for you, and a GET answer that holds another account's private data is proven for you: hunt with account all. Use it for every logged-in request: scripts have no login. Never guess passwords, register users or log in as anyone else unless the user asked for it.", "parameters": {"type": "object", "properties": {"account": {"type": "string"}, "method": {"type": "string"}, "url": {"type": "string"}, "body": {"type": "string", "description": "JSON or form-encoded, may be empty"}}, "required": ["account", "method", "url"]}}}`,
		`{"type": "function", "function": {"name": "prove_access", "description": "Prove that attacker can read owner's private data at a URL (IDOR, missing login check): replays the GET as attacker, owner and anonymous and compares. An access bug only counts once this says PROVEN.", "parameters": {"type": "object", "properties": {"owner": {"type": "string", "description": "account whose data it is"}, "attacker": {"type": "string", "description": "account that must not see it"}, "url": {"type": "string"}}, "required": ["owner", "attacker", "url"]}}}`,
	}
	s = append(s, crawlSchema(list)...)
	if len(names) > 1 && t.canChange() {
		s = append(s, t.changeSchema())
	}
	return s
}

// login checks that name may be used on rawURL, and returns the account (empty for anonymous).
func (t *Tools) login(name, rawURL string) (Account, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" || u.User != nil || strings.ContainsAny(rawURL, " \\\r\n\t") {
		return Account{}, errors.New("not a plain http(s) URL")
	}
	if err := t.Scope.CheckURL(rawURL); err != nil {
		return Account{}, err
	}
	if name == anonymous {
		return Account{}, nil
	}
	a, ok := t.Extra.Accounts[name]
	if !ok {
		return a, fmt.Errorf("no account %q (accounts: %s)", name, strings.Join(t.accountNames(), ", "))
	}
	a.name = name
	if a.Scope != "" {
		sc, err := scope.Parse(a.Scope)
		if err == nil {
			err = sc.CheckURL(rawURL)
		}
		if err != nil {
			return a, fmt.Errorf("account %s belongs to another scope (%s): its login is not sent there", name, a.Scope)
		}
	}
	return a, nil
}

// fetch sends one request in the jail with a's login; the output is whole, with every login masked.
// -q: no .curlrc, which the model's commands could plant in the jail's home. -g: [1-9] in a URL is not a range.
// shortcut: the login is in curl's argv, so other local users can see it in ps while it runs; use curl -K - if that matters.
func (t *Tools) fetch(ctx context.Context, a Account, method, rawURL, body string) (string, int) {
	out, code := t.fetchRaw(ctx, a, method, rawURL, body)
	return t.maskLogins(out), code
}

// fetchRaw: the answer as it came, logins and all. Never for the model.
func (t *Tools) fetchRaw(ctx context.Context, a Account, method, rawURL, body string) (string, int) {
	first, n := t.current(a)
	out, code := t.send(ctx, first, method, rawURL, body)
	if a.Renew == "" && a.Login == nil || !loggedOut(out) || !t.renew(ctx, a, n) {
		return out, code
	}
	again, _ := t.current(a)
	return t.send(ctx, again, method, rawURL, body) // refused for its login, so nothing was done the first time
}

// send makes one request. A read the target refused for coming too fast goes out once more, after the wait.
func (t *Tools) send(ctx context.Context, a Account, method, rawURL, body string) (string, int) {
	out, code := t.sendOnce(ctx, a, method, rawURL, body)
	if t.tooFast(out) && !t.stopped(rawURL) && (method == "GET" || method == "HEAD") && ctx.Err() == nil {
		out, code = t.sendOnce(ctx, a, method, rawURL, body)
		t.tooFast(out)
	}
	return out, code
}

func (t *Tools) sendOnce(ctx context.Context, a Account, method, rawURL, body string) (string, int) {
	out, code := t.request(ctx, a, method, rawURL, body)
	t.observe(ctx, a, method, rawURL, body, out)
	return out, code
}

func (t *Tools) request(ctx context.Context, a Account, method, rawURL, body string) (string, int) {
	t.pace(ctx)
	argv := append([]string{"curl", "-q", "-sS", "-g", "-i", "-m", "20"}, t.programHeaders()...)
	most, _ := ctx.Value(bigKey{}).(int)
	if most > 0 { // the last -m counts; and give up after 5 silent seconds
		argv = append(argv, "-m", "90", "-Y", "1", "-y", "5")
	}
	if ctx.Value(asIsKey{}) != nil {
		argv = append(argv, "--path-as-is")
	}
	argv = append(argv, "-X", method)
	if method == "HEAD" {
		argv = append(argv[:len(argv)-2], "-I")
	}
	for _, k := range sortedNames(a.Headers) {
		argv = append(argv, "-H", k+": "+a.Headers[k])
	}
	if body != "" {
		argv = append(argv, "--data-raw", body)
		if b := bodyType(body); b != formType { // curl's own
			argv = append(argv, "-H", "Content-Type: "+b)
		}
	}
	box := t.box()
	ctx, cancel := context.WithTimeout(ctx, box.Timeout)
	defer cancel()
	cmd := box.command(ctx, append(argv, "--url", rawURL)...)
	out := Capped{most: most}
	cmd.Stdout, cmd.Stderr = &out, &out
	start := time.Now()
	if err := cmd.Run(); err != nil && cmd.ProcessState == nil {
		return "tool error: " + err.Error(), -1
	}
	s, took := strings.TrimSpace(out.String()), time.Since(start)
	if p, ok := ctx.Value(tookKey{}).(*time.Duration); ok {
		*p = took
	}
	t.see(s)
	t.record(ctx, a, method, rawURL, body, s, took)
	return s, cmd.ProcessState.ExitCode()
}

func (t *Tools) programHeaders() (argv []string) {
	if t.Extra != nil {
		for _, k := range sortedNames(t.Extra.Headers) {
			argv = append(argv, "-H", k+": "+t.Extra.Headers[k])
		}
	}
	return argv
}

const formType = "application/x-www-form-urlencoded"

func bodyType(body string) string {
	if b := strings.TrimSpace(body); strings.HasPrefix(b, "{") || strings.HasPrefix(b, "[") {
		return "application/json"
	} else if strings.HasPrefix(b, "<") {
		return "application/xml"
	}
	return formType
}

// maskLogins hides every account's header values, and the single cookies and tokens in them, in text the model sees.
func (t *Tools) maskLogins(s string) string {
	for _, h := range t.logins() {
		n := h[0]
		for k, v := range map[string]string{h[1]: h[2]} {
			parts := []string{v}
			for _, p := range strings.FieldsFunc(v, func(r rune) bool { return r == ';' || r == ' ' }) {
				_, val, ok := strings.Cut(p, "=")
				if !ok || strings.Trim(val, "=") == "" { // base64 padding, not name=value
					val = p
				}
				parts = append(parts, val)
			}
			for _, p := range parts {
				if len(p) >= 8 {
					s = strings.ReplaceAll(s, p, "["+n+"'s "+k+"]")
				}
			}
		}
	}
	return s
}

// noWrite refuses a call that nobody is there to approve.
func noWrite(in string) Result {
	return Result{Input: in, Blocked: "changes are not allowed", Out: "(not run: nobody watches this run, so it may not change or delete anything. Name the address in your report as a lead: the user can check it, or run again with -allow-changes)"}
}

func (t *Tools) requestAs(ctx context.Context, name, method, rawURL, body string) Result {
	if method = strings.ToUpper(method); method == "" {
		method = "GET"
	}
	if strings.Contains(rawURL, Bypass) {
		return t.bypass(ctx, name, method, rawURL, body)
	}
	if t.sweeps(name, rawURL) {
		return t.sweep(ctx, name, method, rawURL, body)
	}
	in := method + " " + rawURL + " as " + name
	if body != "" {
		in += "\n" + body
	}
	if !headerName.MatchString(method) {
		return Result{Input: in, Out: "(not run: bad method)"}
	}
	if t.Extra.NoWrites && writes(method, rawURL, body) {
		return noWrite(in)
	}
	a, err := t.login(name, rawURL)
	if err != nil {
		return Result{Input: in, Blocked: err.Error(), Out: "(not run: " + err.Error() + ")"}
	}
	if r, ok := t.allowed(ctx, "request_as", in); !ok {
		return r
	}
	if method != "GET" && method != "HEAD" {
		t.asked = nil // it may have changed what they answer
		t.shared().sentMu.Lock()
		t.shared().sent = append(t.shared().sent, rawURL+"\n"+body)
		t.shared().sentMu.Unlock()
	}
	start := time.Now()
	out, code := t.fetch(ctx, a, method, rawURL, body)
	r := Result{Out: t.Box.Limit(brief(out), 0), Input: in, Ran: true, Exit: code}
	if method == "GET" && code == 0 {
		if p := t.spot(ctx, name, rawURL, out); p != nil {
			r.Out += "\n\n[osm] another account's private data is in this answer, so it was checked:\n" + p.Out
			r.Verdict = p.Verdict
		}
	}
	if s := t.forOthers(rawURL, []string{name}); s != "" && strings.HasPrefix(status(out), "2") {
		r.Out += "\n\n[osm] " + s
	}
	r.Out += corsNote([]corsSeen{{rawURL, out}})
	r.Out += graphqlFromRequest(method, rawURL, body, out)
	if method == "GET" && code == 0 {
		r.Out += t.seeMenus(rawURL, []string{name}, []string{out}) + t.scripts(ctx, rawURL, out)
	}
	if body != "" && len(t.accountNames()) > 0 {
		if leads := bodyLeads(method, rawURL, body); len(leads) > 0 {
			r.Out += accessLeadsExtra(nil, leads)
		}
	}
	var massLeads []string
	if lead := massAssignLead(method, rawURL, body); lead != "" {
		massLeads = append(massLeads, lead)
	}
	r.Out += massAssignNote(massLeads, bodyOf(out))
	if note := ssrfNote([]string{rawURL}, ssrfBodyLeads(method, rawURL, body)); note != "" {
		r.Out += note
	}
	if note := redirectNote([]string{rawURL}, redirectBodyLeads(method, rawURL, body)); note != "" {
		r.Out += note
	}
	if note := oauthNote([]string{rawURL}); note != "" {
		r.Out += note
	}
	if note := uploadNote([]string{rawURL}, uploadBodyLeads(method, rawURL, body)); note != "" {
		r.Out += note
	}
	if lead := priceLead(method, rawURL, body); lead != "" {
		r.Out += priceNote([]string{lead})
	}
	if lead := raceLead(method, rawURL); lead != "" {
		r.Out += raceNote([]string{lead})
	}
	if lead := mfaLead(method, rawURL); lead != "" {
		r.Out += mfaNote([]string{lead})
	}
	r.Out += jwtNote(append([]jwtSource{{"address", rawURL}, {"request body", body}, {"answer", out}}, jwtHeaders(a.Headers)...)...)
	r.Took = time.Since(start)
	return r
}

// spot looks for other accounts' private values in the whole answer to name (the model sees only its start) and proves
// the first hit. nil: nothing new.
// shortcut: one owner per answer; a third account's data in it is proven when the URL is requested again.
func (t *Tools) spot(ctx context.Context, name, rawURL, out string) *Result {
	for _, owner := range t.accountNames() {
		key := owner + " " + rawURL
		t.shared().sentMu.Lock()
		done := t.shared().proved[key]
		t.shared().sentMu.Unlock()
		if owner == name || done || leaked(t.usable(t.Extra.Accounts[owner], rawURL), out) == "" || t.meantFor(rawURL, name, owner) {
			continue
		}
		r := t.proveAccess(ctx, owner, name, rawURL)
		return &r
	}
	return nil
}

// usable: a's private values that neither this URL nor a request of the model's that may have changed something carried.
// A page may only echo such a value, or show it because the model posted it there.
func (t *Tools) usable(a Account, rawURL string) (ps []string) {
	t.shared().sentMu.Lock()
	defer t.shared().sentMu.Unlock()
	for _, p := range a.Private {
		if !slices.ContainsFunc(append(t.shared().sent, rawURL), func(s string) bool {
			plain, _ := url.QueryUnescape(s) // "" when it isn't encoded text: s itself is checked too
			var js string
			json.Unmarshal([]byte(`"`+strings.NewReplacer(`"`, `\"`, "\n", " ").Replace(s)+`"`), &js) // \u0040 in a JSON body
			return strings.Contains(s, p) || strings.Contains(plain, p) || strings.Contains(js, p)
		}) {
			ps = append(ps, p)
		}
	}
	return ps
}

// leaked: which of the values response shows, "" for none.
func leaked(values []string, response string) string {
	text := html.UnescapeString(response)
	for _, p := range values {
		if strings.Contains(response, p) || strings.Contains(text, p) {
			return p
		}
	}
	return ""
}

func status(response string) string {
	if f := strings.Fields(response); len(f) > 1 && strings.HasPrefix(f[0], "HTTP/") {
		return f[1]
	}
	return ""
}

// proveAccess replays one GET as attacker, owner and nobody. Only a value the user declared private to owner, seen in
// a response that isn't owner's, proves the bug: the model can't supply that, and doesn't know the values.
func (t *Tools) proveAccess(ctx context.Context, ownerName, attackerName, rawURL string) Result {
	in := "GET " + rawURL + " as " + attackerName + ", " + ownerName + ", " + anonymous
	refuse := func(why string) Result { return Result{Input: in, Out: "(not run: " + why + ")"} }
	owner, err := t.login(ownerName, rawURL)
	if err == nil && ownerName == anonymous {
		return refuse("owner must be an account")
	}
	attacker, err2 := t.login(attackerName, rawURL)
	if err := errors.Join(err, err2); err != nil {
		return Result{Input: in, Blocked: err.Error(), Out: "(not run: " + err.Error() + ")"}
	}
	switch {
	case ownerName == attackerName || maps.Equal(owner.Headers, attacker.Headers):
		return refuse("owner and attacker are the same login")
	case len(owner.Private) == 0:
		return refuse("no private value is declared for " + ownerName + ". Ask the user to run: /accounts private " + ownerName + " VALUE, with something only that account may see")
	}
	values := t.usable(owner, rawURL)
	if len(values) == 0 {
		return refuse("every private value of " + ownerName + " is in this URL or was in data you sent, so seeing one proves nothing. Ask the user for another: /accounts private " + ownerName + " VALUE")
	}
	t.shared().sentMu.Lock()
	done := t.shared().proved[ownerName+" "+rawURL]
	t.shared().sentMu.Unlock()
	if done {
		return refuse("already proven for " + ownerName + "'s data at this URL. Go on with an address that isn't")
	}
	if r, ok := t.allowed(ctx, "prove_access", in); !ok {
		return r
	}
	start := time.Now()
	var seen [3]string
	var log strings.Builder
	var st [3]string
	for i, who := range []struct {
		name string
		a    Account
	}{{attackerName, attacker}, {ownerName, owner}, {anonymous, Account{}}} { // attacker first: no cache holds the owner's copy yet
		out, code := t.fetch(ctx, who.a, "GET", rawURL, "")
		if st[i] = status(out); code != 0 || st[i] == "" {
			return Result{Input: in, Ran: true, Exit: code, Took: time.Since(start), Out: "NOT PROVEN: the request as " + who.name + " failed: " + t.Box.Limit(out, 0)}
		}
		seen[i] = leaked(values, out)
		fmt.Fprintf(&log, "\n\n--- as %s: HTTP %s, %s\n%s", who.name, st[i],
			map[bool]string{true: "shows " + ownerName + "'s private value " + seen[i], false: "none of " + ownerName + "'s private values"}[seen[i] != ""],
			excerpt(brief(out), seen[i]))
	}
	if seen[2] == "" && seen[0] != "" {
		log.WriteString(t.startMenus(ctx, rawURL, attackerName, ownerName))
	}
	v := evidence.Verdict{}
	switch {
	case seen[2] == "" && seen[0] != "" && t.meantFor(rawURL, attackerName, ownerName):
		v.Claim = "IDOR: " + attackerName + " reads " + ownerName + "'s data at GET " + rawURL
		v.Reason = "the app itself links this page to " + attackerName + " and not to " + ownerName + ". " + attackerName + " may work there and be meant to see it. Prove it with an account that gets no link to it, or tell the user it is a lead if " + attackerName + " is an ordinary user"
	case seen[2] != "":
		v.OK, v.Claim = true, "Missing login check: anyone can read "+ownerName+"'s private data at GET "+rawURL
	case seen[0] != "":
		v.OK, v.Claim = true, "IDOR: "+attackerName+" can read "+ownerName+"'s private data at GET "+rawURL
	default:
		v.Claim = "IDOR: " + attackerName + " reads " + ownerName + "'s data at GET " + rawURL
		switch st[0][0] {
		case '4':
			v.Reason = attackerName + " is refused (HTTP " + st[0] + "): the check works here"
		case '3':
			v.Reason = attackerName + " is redirected (HTTP " + st[0] + "): refused, or the login has expired"
		default:
			v.Reason = attackerName + "'s response shows none of " + ownerName + "'s private values"
			if seen[1] == "" {
				v.Reason += ", and neither does " + ownerName + "'s own: this URL can't be judged. If it holds data only " + ownerName + " may see, ask the user to declare it (/accounts private " + ownerName + " VALUE) and try again"
			}
		}
	}
	if n := len(owner.Private) - len(values); n > 0 && !v.OK {
		v.Reason += fmt.Sprintf(" (%d of them left out: in this URL or in data you sent)", n)
	}
	head := "NOT PROVEN: " + v.Reason
	if v.OK {
		t.shared().sentMu.Lock()
		if t.shared().proved == nil {
			t.shared().proved = map[string]bool{}
		}
		t.shared().proved[ownerName+" "+rawURL] = true
		t.shared().sentMu.Unlock()
		head = "PROVEN: " + v.Claim + chainNote(v.Claim)
		who := attacker
		if seen[2] != "" {
			who = Account{}
		}
		t.report(ctx, who, "GET", rawURL, "", v.Claim, v.Claim+log.String())
	}
	if v.OK || seen[1] != "" { // else this address could not be judged
		t.recordAccessCoverage(rawURL, v.OK)
	}
	return Result{Out: head + log.String(), Input: in, Ran: true, Took: time.Since(start), Verdict: &v}
}

// excerpt: the part of a response around value, or its start: enough for a report, short enough for the context.
func excerpt(s, value string) string {
	const n = 300
	i := 0
	if value != "" {
		i = max(strings.Index(s, value), 0)
	}
	from, to := max(0, i-n), min(len(s), i+len(value)+n)
	line, _, _ := strings.Cut(s, "\n")
	cut := strings.ToValidUTF8(s[from:to], "")
	if from > 0 {
		cut = strings.TrimSpace(line) + "\n…" + cut
	}
	if to < len(s) {
		cut += "…"
	}
	return cut
}
