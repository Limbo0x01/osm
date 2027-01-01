package tools

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// Bypass after a path that answers 401 or 403 asks for it in the other spellings that a proxy and the app behind it may read differently.
const Bypass = "{bypass}"

type asIsKey struct{} // context: curl sends the path as it is, and doesn't work out /./ by itself

// spellings of a path without a slash at its end.
func spellings(p string) []string {
	n := strings.LastIndex(p, "/") + 1
	dir, last := p[:n], p[n:]
	out := []string{p + "/", p + "/.", "/." + p, "/" + p, "/;" + p, p + ";", p + "%2f", p + "%20", p + "%09", p + ".json"}
	if last[0] != '%' {
		out = append(out, dir+fmt.Sprintf("%%%02x", last[0])+last[1:])
	}
	if up := strings.ToUpper(last); up != last {
		out = append(out, dir+up)
	}
	return out
}

// bypass GETs a refused path in its other spellings until one is answered. A name that doesn't exist, spelled in the same way, must not be
// answered too: some apps have a page for everything.
func (t *Tools) bypass(ctx context.Context, name, method, rawURL, body string) Result {
	in := method + " " + rawURL + " as " + name
	refuse := func(why string) Result { return Result{Input: in, Out: "(not run: " + why + ")"} }
	before, after, _ := strings.Cut(rawURL, Bypass)
	u, err := url.Parse(before)
	switch {
	case method != "GET" || body != "":
		return refuse(Bypass + " is for GET without a body")
	case err != nil || u.RawQuery != "" || strings.Trim(u.Path, "/") == "" || after != "" && after[0] != '?' || strings.ContainsAny(rawURL, " ") || strings.Contains(after, "{"):
		return refuse(Bypass + " goes right after one path that is refused: /admin" + Bypass)
	case !t.MayGuess():
		return refuse("trying other spellings of a refused path is off. Only the user can allow it for this target, with /rules guess")
	}
	p := strings.TrimRight(u.EscapedPath(), "/")
	at := func(path string) string { return u.Scheme + "://" + u.Host + path + after }
	a, err := t.login(name, at(p))
	if err != nil {
		return Result{Input: in, Blocked: err.Error(), Out: "(not run: " + err.Error() + ")"}
	}
	if r, ok := t.allowed(ctx, "request_as", in); !ok {
		return r
	}
	start, lines := time.Now(), []string{}
	ctx = context.WithValue(ctx, asIsKey{}, true)
	get := func(path string) (string, string) {
		out, _ := t.fetch(ctx, a, "GET", at(path), "")
		code := status(out)
		lines = append(lines, at(path)+"  "+name+" "+code)
		return out, code
	}
	done := func(s string) Result {
		return Result{Input: in, Ran: true, Took: time.Since(start), Out: strings.Join(lines, "\n") + "\n\n" + s}
	}
	if _, code := get(p); code != "401" && code != "403" {
		return done("The path itself isn't refused with 401 or 403, so there is nothing to get around.")
	}
	none := p[:strings.LastIndex(p, "/")+1] + fmt.Sprintf("osm%d", number())
	for i, v := range spellings(p) {
		if ctx.Err() != nil || t.stopped(at(v)) {
			return done("(stopped: not every spelling was tried)")
		}
		out, code := get(v)
		if !strings.HasPrefix(code, "2") || bodyOf(out) == "" {
			continue
		}
		if _, other := get(spellings(none)[i]); strings.HasPrefix(other, "2") {
			continue
		}
		return done("LEAD: " + at(v) + " is answered, the plain path is refused, and a name that doesn't exist isn't answered when spelled like that. It only counts if this is what the plain path protects, " +
			"and not a login or error page: check, then prove what it gives away.\n\n" + t.Box.Limit(brief(out), 0))
	}
	return done("No other spelling was answered with something of its own.")
}
