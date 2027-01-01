package tools

import (
	"encoding/json"
	"net/url"
	"slices"
	"strings"
)

// Open-redirect leads: places osm already saw where the browser may be sent
// to an address the caller chooses, named for the model. Nothing extra is
// requested, and no parameter, field or token value is shown.

const redirectMost = 12

// redirectNames: parameter/field names that say "send the browser here next".
// Compared with case, "-" and "_" removed, so return_url, returnUrl and
// return-url all match.
var redirectNames = map[string]bool{
	"next": true, "return": true, "returnto": true, "returnurl": true,
	"returnpath": true, "redirect": true, "redirectto": true,
	"redirecturl": true, "redirecturi": true, "redir": true,
	"continue": true, "destination": true, "dest": true, "goto": true,
	"forward": true, "checkouturl": true, "successurl": true,
	"cancelurl": true, "callbackurl": true, "postlogin": true,
	"afterlogin": true, "targeturl": true,
}

// redirectWeak: names that are only a lead when the value already points
// off-site; on their own they are too common to name.
var redirectWeak = map[string]bool{
	"url": true, "link": true, "target": true, "path": true, "to": true,
	"out": true, "view": true,
}

// redirectPaths: path words for endpoints whose job is sending you onward.
var redirectPaths = map[string]bool{
	"redirect": true, "redir": true, "goto": true, "forward": true,
	"continue": true, "outbound": true, "exit": true,
}

// redirectAuthPaths: sign-in/out endpoints, where a redirect parameter is
// worth more (phishing trust, OAuth code/token leakage).
var redirectAuthPaths = map[string]bool{
	"login": true, "logout": true, "signin": true, "signout": true,
	"auth": true, "oauth": true, "oauth2": true, "callback": true,
	"sso": true, "authorize": true,
}

func redirectName(name string) string {
	return strings.NewReplacer("-", "", "_", "").Replace(strings.ToLower(strings.TrimSpace(name)))
}

func redirectField(name string) bool { return redirectNames[redirectName(name)] }

// offSite: a value that already points away from host — absolute or
// protocol-relative address on another host, backslash tricks browsers
// normalize, an encoded form of those, or a script/data scheme. The value
// itself is never shown.
func offSite(v, host string) bool {
	v = strings.TrimSpace(v)
	for i := 0; i < 2; i++ { // one or two rounds of percent-encoding
		low := strings.ToLower(v)
		if strings.HasPrefix(low, "javascript:") || strings.HasPrefix(low, "data:") ||
			strings.HasPrefix(low, "vbscript:") {
			return true
		}
		norm := strings.ReplaceAll(v, "\\", "/")
		if u, err := url.Parse(norm); err == nil && u.Host != "" &&
			!strings.EqualFold(u.Host, host) {
			return true
		}
		dec, err := url.QueryUnescape(v)
		if err != nil || dec == v {
			return false
		}
		v = dec
	}
	return false
}

func redirectAddress(u *url.URL) string {
	if u.Host == "" {
		return ""
	}
	return u.Host + u.Path // no query: values there may be secrets
}

func pathWords(path string) []string {
	return strings.FieldsFunc(strings.ToLower(path), func(r rune) bool {
		return r == '/' || r == '-' || r == '_' || r == '.'
	})
}

// redirectLeads notices redirect parameters and redirector endpoints in
// addresses osm already collected.
func redirectLeads(addresses []string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(lead string) {
		if lead != "" && !seen[lead] && len(out) < redirectMost {
			seen[lead] = true
			out = append(out, lead)
		}
	}
	for _, raw := range addresses {
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		addr := redirectAddress(u)
		if addr == "" {
			continue
		}
		auth := false
		for _, seg := range pathWords(u.Path) {
			if redirectAuthPaths[seg] {
				auth = true
			}
			if redirectPaths[seg] {
				add(addr + "  endpoint whose job is sending you onward (" + seg + ")")
				break
			}
		}
		for name, vals := range u.Query() {
			strong, weak := redirectField(name), redirectWeak[redirectName(name)]
			if !strong && !weak {
				continue
			}
			for _, v := range vals {
				off := offSite(v, u.Host)
				if !strong && !off {
					continue
				}
				lead := addr + "?" + name + "={url}  parameter that chooses where the browser goes next"
				if off {
					lead += " (value already points off-site)"
				}
				if auth {
					lead += " (sign-in/out flow)"
				}
				add(lead)
				break
			}
		}
	}
	slices.Sort(out)
	return out
}

// redirectBodyFields: redirect-choosing field paths in a JSON or form-encoded
// body, names only, never values. Bounded like the other body scans.
func redirectBodyFields(body, host string) []string {
	if len(body) > 64<<10 {
		body = body[:64<<10]
	}
	seen := map[string]bool{}
	var out []string
	add := func(path string) {
		if path != "" && !seen[path] && len(out) < redirectMost {
			seen[path] = true
			out = append(out, path)
		}
	}
	var walk func(v any, path string, depth int)
	walk = func(v any, path string, depth int) {
		if depth > 6 {
			return
		}
		switch x := v.(type) {
		case map[string]any:
			for k, val := range x {
				p := k
				if path != "" {
					p = path + "." + k
				}
				if s, ok := val.(string); ok &&
					(redirectField(k) || redirectWeak[redirectName(k)] && offSite(s, host)) {
					add(p)
				}
				walk(val, p, depth+1)
			}
		case []any:
			for _, e := range x {
				walk(e, path+"[]", depth+1)
			}
		}
	}
	var doc any
	if json.Unmarshal([]byte(body), &doc) == nil {
		walk(doc, "", 0)
	} else if vals, err := url.ParseQuery(body); err == nil {
		for name, vs := range vals {
			for _, v := range vs {
				if redirectField(name) || redirectWeak[redirectName(name)] && offSite(v, host) {
					add(name)
					break
				}
			}
		}
	}
	slices.Sort(out)
	return out
}

// redirectBodyLeads: one line per redirect-choosing body field.
func redirectBodyLeads(method, rawURL, body string) []string {
	u, err := url.Parse(rawURL)
	if err != nil || redirectAddress(u) == "" {
		return nil
	}
	var out []string
	for _, f := range redirectBodyFields(body, u.Host) {
		out = append(out, method+" "+redirectAddress(u)+"  body field "+f+"={url}")
	}
	return out
}

// redirectFormLeads: redirect-choosing field names in a crawled form;
// nothing submitted.
func redirectFormLeads(method, action string, fields []string) []string {
	u, err := url.Parse(action)
	if err != nil || redirectAddress(u) == "" {
		return nil
	}
	if method = strings.ToUpper(strings.TrimSpace(method)); method == "" {
		method = "GET"
	}
	var out []string
	for _, f := range fields {
		// field strings may carry a type, e.g. "next(hidden)": name is before "("
		name, _, _ := strings.Cut(f, "(")
		if redirectField(name) {
			out = append(out, method+" "+redirectAddress(u)+"  form field "+strings.TrimSpace(name)+"={url}")
		}
	}
	return out
}

// redirectNote is the note appended to crawl/request output, "" when quiet.
func redirectNote(addresses, extra []string) string {
	leads := append(redirectLeads(addresses), extra...)
	slices.Sort(leads)
	leads = slices.Compact(leads)
	if len(leads) > redirectMost {
		leads = leads[:redirectMost]
	}
	if len(leads) == 0 {
		return ""
	}
	return "\n[osm] Open-redirect leads (leads, not findings; load \"open-redirect\", prove only with an address you own: set the parameter/field to it and check where the answer sends the browser, then stop):\n  " + strings.Join(leads, "\n  ")
}
