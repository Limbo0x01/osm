package tools

import (
	"cmp"
	"context"
	_ "embed"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"osm/internal/caido"
)

// The user's Caido, both ways: the agent reads the traffic they recorded while browsing (in scope only, logins hidden),
// and osm's own requests, proofs and replay tabs show up there.

const (
	historyPage  = 250 // entries asked for at a time
	historyPages = 8
	historyLines = 60 // shown to the model
	recordTime   = 5 * time.Second
)

var (
	// headers that log someone in. The model sees their names only.
	loginRE = regexp.MustCompile(`(?im)^(cookie|set-cookie|authorization|proxy-authorization|api-?key|x-[\w-]*(?:token|key|auth|session|csrf|xsrf)[\w-]*|[\w-]*(?:csrf|xsrf|access|auth|session)-?token):[^\r\n]*`)
	jwtRE   = regexp.MustCompile(`eyJ[\w-]{5,}\.[\w-]{5,}\.[\w-]*`)
	// "password": "x", access_token=x
	secretRE = regexp.MustCompile(`(?i)([\w-]*(?:passw(?:or)?d|passwd|secret|token|api_?key|session_?id|otp)[\w-]*(?:"\s*:\s*"|=))[^"&\s<>]+`)
)

//go:embed caido.md
var caidoGuide string // from Caido's documentation and its official skill (github.com/caido/skills), for these tools

// caidoTalk: the text is about the user's Caido.
var caidoTalk = regexp.MustCompile(`(?i)\bc(aido|iado)\b|\b(proxy|http) history\b|\bhttpql\b`)

func (t *Tools) caidoSchemas() []string {
	if t.Extra.Caido == nil {
		return nil
	}
	return []string{
		`{"type": "function", "function": {"name": "caido_search", "description": "List requests the user made to the targets while browsing, from their Caido proxy, newest first. Use it early: it shows the app's real addresses, ids and bodies.", "parameters": {"type": "object", "properties": {"filter": {"type": "string", "description": "HTTPQL, may be empty. e.g. req.path.cont:\"/api/\" AND req.method.eq:\"POST\", resp.code.gte:400, or resp.raw.cont:\"email\""}}, "required": []}}}`,
		`{"type": "function", "function": {"name": "caido_read", "description": "One request from caido_search with its whole answer. Its login is hidden: to send it again use request_as or http_request.", "parameters": {"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]}}}`,
		`{"type": "function", "function": {"name": "caido_show", "description": "List what is in the user's Caido, without what: an overview. The way to check that Caido works, and the only way to see its projects, hosts and findings.", "parameters": {"type": "object", "properties": {"what": {"type": "string", "enum": ["` + strings.Join(caido.Lists, `", "`) + `"]}}, "required": []}}}`,
		`{"type": "function", "function": {"name": "caido_docs", "description": "Search Caido's whole documentation: how any part of it works and where it is in its window (replay, automate, intercept, workflows, match and replace, plugins, certificates, settings, errors).", "parameters": {"type": "object", "properties": {"query": {"type": "string", "description": "a few words"}}, "required": ["query"]}}}`,
		`{"type": "function", "function": {"name": "caido_do", "description": "Change something in the user's Caido, when they ask for it.", "parameters": {"type": "object", "properties": {"action": {"type": "string", "enum": ["open_project", "create_project", "create_scope", "replay_tab"]}, "name": {"type": "string", "description": "of the project, scope or tab"}, "id": {"type": "string", "description": "replay_tab: the request"}, "in": {"type": "string", "description": "create_scope: hosts, comma-separated, e.g. *.acme.com"}, "out": {"type": "string", "description": "create_scope: hosts left out"}}, "required": ["action", "name"]}}}`,
	}
}

// hideLogins: other people's and unknown logins, by where they stand; maskLogins knows only the test accounts'.
func hideLogins(s string) string {
	return secretRE.ReplaceAllString(jwtRE.ReplaceAllString(loginRE.ReplaceAllString(s, "$1: [hidden]"), "[hidden token]"), "$1[hidden]")
}

func (t *Tools) caidoSearch(ctx context.Context, filter string) Result {
	in := "caido history " + filter
	if r, ok := t.allowed(ctx, "caido_search", in); !ok {
		return r
	}
	start := time.Now()
	var lines []string
	seen := map[string]bool{}
	outside, more := map[string]bool{}, false
scan:
	for p := 0; p < historyPages; p++ {
		rs, err := t.Extra.Caido.Search(ctx, filter, historyPage, p*historyPage)
		if err != nil {
			out := "(" + err.Error() + ")"
			if strings.Contains(out, "HTTPQL") {
				out += "\nA filter is namespace.field.operator:value, e.g. req.path.cont:\"/api/\" AND resp.code.gte:400. Text in double quotes, numbers without, and no NOT: ncont, ne, nregex."
			}
			return Result{Input: in, Out: out}
		}
		for _, r := range rs {
			u := r.URL()
			key := r.Method + " " + u
			switch {
			case r.Mine || seen[key] || filter == "" && assetRE.MatchString(r.Path):
				continue
			case t.Scope.CheckURL(u) != nil:
				outside[r.Host] = true
				continue
			case len(lines) == historyLines:
				more = true
				break scan
			}
			seen[key] = true
			lines = append(lines, fmt.Sprintf("#%s  %s %s  -> %d, %d bytes", r.ID, r.Method, hideLogins(u), r.Status, r.Length))
		}
		if len(rs) < historyPage {
			break
		}
	}
	out := strings.Join(lines, "\n")
	if out == "" {
		out = "(nothing in scope matches)"
		if strings.TrimSpace(filter) == "" { // no filter will find more: say what is missing
			out = "(Caido works, but its open project has no requests of the user's within osm's scope " + t.Scope.String() +
				" yet. No filter changes that: the user has to browse the target through Caido's proxy, or widen the scope with /scope)"
		}
	}
	if more {
		out += "\n(more: narrow it with a filter)"
	}
	out += t.leftOut(outside)
	return Result{Input: in, Out: t.Box.Limit(t.maskLogins(out), 0), Took: time.Since(start)}
}

// leftOut names the hosts a listing doesn't show, so the user can be told which to add.
func (t *Tools) leftOut(hosts map[string]bool) string {
	if len(hosts) == 0 {
		return ""
	}
	l := sortedNames(hosts)
	more := ""
	if len(l) > 15 {
		l, more = l[:15], fmt.Sprintf(" and %d more", len(l)-15)
	}
	return "\n(left out, not in osm's scope: " + strings.Join(l, ", ") + more + ". To add one the user types: /scope " + t.Scope.String() + ",HOST)"
}

// caidoShow lists something in Caido. Findings outside the scope are left out, as in caidoSearch; hosts show by name only.
func (t *Tools) caidoShow(ctx context.Context, what string) Result {
	in := strings.TrimSpace("caido " + what)
	if r, ok := t.allowed(ctx, "caido_show", in); !ok {
		return r
	}
	start := time.Now()
	var b strings.Builder
	whats := []string{what}
	if what = strings.TrimSpace(what); what == "" || what == "overview" {
		v, project, err := t.Extra.Caido.Status(ctx)
		if err != nil {
			return Result{Input: in, Out: "(" + err.Error() + ")"}
		}
		fmt.Fprintf(&b, "Caido %s is connected. Open project: %s\nosm's scope: %s\n", v, cmp.Or(project, "none, the user has to open one"), t.Scope.String())
		if whats = []string{"projects", "hosts", "scopes", "findings", "replays"}; project == "" {
			whats = whats[:1]
		}
	}
	for _, w := range whats {
		items, err := t.Extra.Caido.Show(ctx, w)
		if err != nil {
			return Result{Input: in, Out: "(" + err.Error() + ")"}
		}
		fmt.Fprintf(&b, "%s: %d\n", w, len(items))
		outside := map[string]bool{}
		for i, it := range items {
			if i == historyLines {
				fmt.Fprintf(&b, "  ... and %d more\n", len(items)-i)
				break
			}
			note := ""
			if it.URL != "" && t.Scope.CheckURL(it.URL) != nil {
				if w != "hosts" {
					u, _ := url.Parse(it.URL)
					outside[u.Hostname()] = true
					continue
				}
				note = "  (not in osm's scope)"
			}
			b.WriteString("  " + it.Text + note + "\n")
		}
		b.WriteString(strings.TrimPrefix(t.leftOut(outside)+"\n", "\n"))
	}
	return Result{Input: in, Out: t.Box.Limit(t.maskLogins(hideLogins(strings.TrimSpace(b.String()))), 0), Took: time.Since(start)}
}

// caidoDo changes something in Caido; nothing here deletes or sends.
func (t *Tools) caidoDo(ctx context.Context, action, name, id, hosts, not string) Result {
	list := func(s string) []string {
		return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' })
	}
	in, id := strings.TrimSpace("caido "+action+" "+name), strings.TrimPrefix(strings.TrimSpace(id), "#")
	cl := t.Extra.Caido
	var do func() error
	done := ""
	switch action {
	case "open_project":
		do, done = func() error { return cl.OpenProject(ctx, name) }, "opened the project "+name
	case "create_project":
		do, done = func() error { return cl.CreateProject(ctx, name) }, "created the project "+name+" and opened it"
	case "create_scope":
		in += ": " + hosts + map[bool]string{true: " not " + not}[not != ""]
		do, done = func() error { return cl.CreateScope(ctx, name, list(hosts), list(not)) }, "created the scope "+name+" in Caido. osm's own scope is unchanged: the user takes it over with /caido scope "+name
	case "replay_tab":
		in += " from #" + id
		do, done = func() error {
			r, err := cl.Get(ctx, id)
			if err != nil {
				return err
			}
			if err := t.Scope.CheckURL(r.URL()); err != nil {
				return err
			}
			return cl.Replay(ctx, id, name)
		}, "made the Replay tab "+name+". Nothing was sent: the user presses Send there"
	default:
		return t.refuse(in, "no such action")
	}
	if r, ok := t.allowed(ctx, "caido_do", in); !ok {
		return r
	}
	start := time.Now()
	if err := do(); err != nil {
		return Result{Input: in, Out: "(not done: " + err.Error() + ")"}
	}
	return Result{Input: in, Out: done, Took: time.Since(start)}
}

func (t *Tools) caidoRead(ctx context.Context, id string) Result {
	id = strings.TrimPrefix(strings.TrimSpace(id), "#")
	in := "caido request " + id
	if r, ok := t.allowed(ctx, "caido_read", in); !ok {
		return r
	}
	start := time.Now()
	r, err := t.Extra.Caido.Get(ctx, id)
	if err != nil {
		return Result{Input: in, Out: "(" + err.Error() + ")"}
	}
	if err := t.Scope.CheckURL(r.URL()); err != nil {
		return Result{Input: in, Blocked: err.Error(), Out: "(not shown: " + err.Error() + ")"}
	}
	out := r.Method + " " + r.URL() + "\n\n--- request\n" + strings.TrimSpace(r.Raw) + "\n\n--- answer\n" + brief(r.Response)
	return Result{Input: in, Out: t.Box.Limit(t.maskLogins(hideLogins(out)), 0), Took: time.Since(start)}
}

// record puts a request osm sent and its answer (curl -i's output) into Caido, as it was sent: with its login, so that
// the user can replay it.
func (t *Tools) record(ctx context.Context, a Account, method, rawURL, body, out string, took time.Duration) {
	if t.Extra == nil || t.Extra.Caido == nil {
		return
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return
	}
	r := caido.Request{Method: method, Host: u.Hostname(), Path: u.EscapedPath(), Query: u.RawQuery, TLS: u.Scheme == "https", Port: map[string]int{"http": 80, "https": 443}[u.Scheme]}
	if n, _ := strconv.Atoi(u.Port()); n > 0 {
		r.Port = n
	}
	if r.Path == "" {
		r.Path = "/"
	}
	target := r.Path
	if r.Query != "" {
		target += "?" + r.Query
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: osm\r\nAccept: */*\r\n", method, target, u.Host)
	for _, k := range sortedNames(t.Extra.Headers) {
		fmt.Fprintf(&b, "%s: %s\r\n", k, t.Extra.Headers[k])
	}
	for _, k := range sortedNames(a.Headers) {
		fmt.Fprintf(&b, "%s: %s\r\n", k, a.Headers[k])
	}
	if body != "" {
		fmt.Fprintf(&b, "Content-Type: %s\r\nContent-Length: %d\r\n", bodyType(body), len(body))
	}
	r.Raw = b.String() + "\r\n" + body
	if r.Status, _ = strconv.Atoi(status(out)); r.Status > 0 {
		r.Response = out
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recordTime)
	defer cancel()
	id, err := t.Extra.Caido.Record(ctx, r, took)
	if err != nil {
		return // /caido says why
	}
	s := t.shared()
	s.sentMu.Lock()
	defer s.sentMu.Unlock()
	if s.inCaido == nil {
		s.inCaido = map[string]string{}
	}
	s.inCaido[requestKey(a, method, rawURL, body)] = id
}

func requestKey(a Account, method, rawURL, body string) string {
	return method + " " + rawURL + " " + a.name + "\n" + body
}

// report puts a proven bug into Caido, on the request that showed it.
func (t *Tools) report(ctx context.Context, a Account, method, rawURL, body, claim, text string) {
	t.foundBug(rawURL, claim)
	if t.Extra == nil || t.Extra.Caido == nil {
		return
	}
	s := t.shared()
	s.sentMu.Lock()
	id := s.inCaido[requestKey(a, method, rawURL, body)]
	s.sentMu.Unlock()
	if id == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recordTime)
	defer cancel()
	t.Extra.Caido.Finding(ctx, id, claim, text) // the finding itself is in osm's state: Caido's copy may fail
}

// LoginHeaders: the headers of a recorded request that log its user in.
func LoginHeaders(raw string) map[string]string {
	head, _, _ := strings.Cut(strings.ReplaceAll(raw, "\r\n", "\n"), "\n\n")
	out := map[string]string{}
	for _, l := range strings.Split(head, "\n") {
		if k, v, ok := strings.Cut(l, ":"); ok && loginRE.MatchString(l) && strings.TrimSpace(v) != "" {
			out[k] = strings.TrimSpace(v)
		}
	}
	return out
}
