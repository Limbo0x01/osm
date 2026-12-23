package tools

import (
	"context"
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

func (t *Tools) caidoSchemas() []string {
	if t.Extra.Caido == nil {
		return nil
	}
	return []string{
		`{"type": "function", "function": {"name": "caido_search", "description": "List requests the user made to the targets while browsing, from their Caido proxy, newest first. Use it early: it shows the app's real addresses, ids and bodies.", "parameters": {"type": "object", "properties": {"filter": {"type": "string", "description": "HTTPQL, may be empty. e.g. req.path.cont:\"/api/\" AND req.method.eq:\"POST\", resp.code.gte:400, or resp.raw.cont:\"email\""}}, "required": []}}}`,
		`{"type": "function", "function": {"name": "caido_read", "description": "One request from caido_search with its whole answer. Its login is hidden: to send it again use request_as or http_request.", "parameters": {"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]}}}`,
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
	outside, more := 0, false
scan:
	for p := 0; p < historyPages; p++ {
		rs, err := t.Extra.Caido.Search(ctx, filter, historyPage, p*historyPage)
		if err != nil {
			return Result{Input: in, Out: "(" + err.Error() + ")"}
		}
		for _, r := range rs {
			u := r.URL()
			key := r.Method + " " + u
			switch {
			case r.Mine || seen[key] || filter == "" && assetRE.MatchString(r.Path):
				continue
			case t.Scope.CheckURL(u) != nil:
				outside++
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
	if outside > 0 {
		out += fmt.Sprintf("\n(%d requests to hosts outside the scope are left out)", outside)
	}
	return Result{Input: in, Out: t.Box.Limit(t.maskLogins(out), 0), Took: time.Since(start)}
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
