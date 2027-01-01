package tools

import (
	"encoding/json"
	"net/url"
	"slices"
	"strings"
)

// SSRF leads: places osm already saw where the server may fetch an address the
// caller chooses, named for the model. Nothing extra is requested, and no
// parameter, field or token value is shown.

const ssrfMost = 12

// ssrfNames: parameter/field names that say "the server fetches this address".
// Compared with case, "-" and "_" removed, so image_url, imageUrl and
// image-url all match.
var ssrfNames = map[string]bool{
	"url": true, "uri": true, "callback": true, "callbackurl": true,
	"webhook": true, "webhookurl": true, "fetch": true, "fetchurl": true,
	"proxy": true, "proxyurl": true, "imageurl": true, "imgurl": true,
	"avatarurl": true, "fileurl": true, "importurl": true, "feedurl": true,
	"sourceurl": true, "remoteurl": true, "downloadurl": true,
	"previewurl": true, "linkurl": true, "siteurl": true, "targeturl": true,
	"host": true, "hostname": true, "endpoint": true,
}

// ssrfStrong: names that are a lead even before a value is seen (a form field).
var ssrfStrong = map[string]bool{
	"callback": true, "callbackurl": true, "webhook": true, "webhookurl": true,
	"fetch": true, "fetchurl": true, "proxy": true, "proxyurl": true,
	"importurl": true, "remoteurl": true,
}

// ssrfPaths: path words for endpoints whose job is fetching something.
var ssrfPaths = map[string]bool{
	"import": true, "fetch": true, "proxy": true, "preview": true,
	"unfurl": true, "webhook": true, "webhooks": true, "screenshot": true,
}

func ssrfName(name string) string {
	return strings.NewReplacer("-", "", "_", "").Replace(strings.ToLower(strings.TrimSpace(name)))
}

// ssrfField: does this parameter/field name take an address the server fetches?
func ssrfField(name string) bool {
	n := ssrfName(name)
	return ssrfNames[n] || strings.HasSuffix(n, "url") && len(n) > 3
}

// urlish: a value that looks like an address, not a word or a number.
func urlish(v string) bool {
	v = strings.TrimSpace(v)
	low := strings.ToLower(v)
	return strings.Contains(low, "://") || strings.HasPrefix(v, "//") ||
		strings.Contains(low, "%3a%2f%2f") || strings.HasPrefix(low, "http%3a")
}

func ssrfAddress(u *url.URL) string {
	if u.Host == "" {
		return ""
	}
	return u.Host + u.Path // no query: values there may be secrets
}

// ssrfLeads notices URL-valued parameters and fetch-like endpoints in
// addresses osm already collected.
func ssrfLeads(addresses []string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(lead string) {
		if lead != "" && !seen[lead] && len(out) < ssrfMost {
			seen[lead] = true
			out = append(out, lead)
		}
	}
	for _, raw := range addresses {
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		addr := ssrfAddress(u)
		if addr == "" {
			continue
		}
		for name, vals := range u.Query() {
			if !ssrfField(name) {
				continue
			}
			for _, v := range vals {
				if urlish(v) || ssrfStrong[ssrfName(name)] {
					add(addr + "?" + name + "={url}  parameter that takes an address")
					break
				}
			}
		}
		for _, seg := range strings.FieldsFunc(strings.ToLower(u.Path), func(r rune) bool {
			return r == '/' || r == '-' || r == '_' || r == '.'
		}) {
			if ssrfPaths[seg] {
				add(addr + "  endpoint whose job is fetching (" + seg + ")")
				break
			}
		}
	}
	slices.Sort(out)
	return out
}

// ssrfBodyFields: address-taking field paths in a JSON or form-encoded body,
// names only, never values. Bounded like the other body scans.
func ssrfBodyFields(body string) []string {
	if len(body) > 64<<10 {
		body = body[:64<<10]
	}
	seen := map[string]bool{}
	var out []string
	add := func(path string) {
		if path != "" && !seen[path] && len(out) < ssrfMost {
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
				if s, ok := val.(string); ok && ssrfField(k) && (urlish(s) || ssrfStrong[ssrfName(k)]) {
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
			if !ssrfField(name) {
				continue
			}
			for _, v := range vs {
				if urlish(v) || ssrfStrong[ssrfName(name)] {
					add(name)
					break
				}
			}
		}
	}
	slices.Sort(out)
	return out
}

// ssrfBodyLeads: one line per address-taking body field, endpoint + field.
func ssrfBodyLeads(method, rawURL, body string) []string {
	u, err := url.Parse(rawURL)
	if err != nil || ssrfAddress(u) == "" {
		return nil
	}
	var out []string
	for _, f := range ssrfBodyFields(body) {
		out = append(out, method+" "+ssrfAddress(u)+"  body field "+f+"={url}")
	}
	return out
}

// ssrfFormLeads: address-taking field names in a crawled form; nothing submitted.
func ssrfFormLeads(method, action string, fields []string) []string {
	u, err := url.Parse(action)
	if err != nil || ssrfAddress(u) == "" {
		return nil
	}
	if method = strings.ToUpper(strings.TrimSpace(method)); method == "" {
		method = "GET"
	}
	var out []string
	for _, f := range fields {
		// field strings may carry a type, e.g. "ref(hidden)": the name is before "("
		name, _, _ := strings.Cut(f, "(")
		if ssrfField(name) {
			out = append(out, method+" "+ssrfAddress(u)+"  form field "+strings.TrimSpace(name)+"={url}")
		}
	}
	return out
}

// ssrfNote is the note appended to crawl/request output, "" when nothing to say.
func ssrfNote(addresses, extra []string) string {
	leads := append(ssrfLeads(addresses), extra...)
	slices.Sort(leads)
	leads = slices.Compact(leads)
	if len(leads) > ssrfMost {
		leads = leads[:ssrfMost]
	}
	if len(leads) == 0 {
		return ""
	}
	return "\n[osm] SSRF leads (leads, not findings; load \"ssrf\", prove only with a callback address you own: point the parameter/field at it and see whether the server asks for it, then stop):\n  " + strings.Join(leads, "\n  ")
}
