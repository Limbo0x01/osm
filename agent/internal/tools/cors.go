package tools

import (
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// CORS leads from response headers osm already collected: no extra requests, and origin values are
// shown only as a scheme://host pattern, never with userinfo, a path or a query that could carry a secret.

type corsSeen struct{ address, out string }

var corsSensitive = []string{"authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token", "x-session-id"}

func corsHeaders(out string) map[string][]string {
	if !strings.HasPrefix(out, "HTTP/") {
		return nil
	}
	head, _, ok := strings.Cut(strings.ReplaceAll(out[:min(len(out), 16<<10)], "\r\n", "\n"), "\n\n")
	if !ok {
		head = out[:min(len(out), 16<<10)]
	}
	h := map[string][]string{}
	last := ""
	for _, line := range strings.Split(head, "\n")[1:] {
		if len(line) > 0 && (line[0] == ' ' || line[0] == '\t') && last != "" { // a folded header
			h[last][len(h[last])-1] += " " + strings.TrimSpace(line)
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		last = strings.ToLower(strings.TrimSpace(name))
		h[last] = append(h[last], strings.TrimSpace(value))
	}
	return h
}

// originPattern: an allow-origin value as scheme://host, "*" or "null"; anything else is not shown.
func originPattern(v string) string {
	v = strings.TrimSpace(v)
	if v == "*" || strings.EqualFold(v, "null") {
		return strings.ToLower(v)
	}
	u, err := url.Parse(v)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "{origin}"
	}
	return u.Scheme + "://" + strings.ToLower(u.Host)
}

func corsEndpoint(address string) string {
	u, err := url.Parse(address)
	if err != nil || u.Host == "" {
		return "{address}"
	}
	return u.Host + u.Path
}

func corsList(h map[string][]string, name string) []string {
	var out []string
	for _, v := range h[name] {
		for _, p := range strings.Split(v, ",") {
			if p = strings.TrimSpace(p); p != "" && !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	return out
}

func corsLead(s corsSeen) string {
	h := corsHeaders(s.out)
	origins := corsList(h, "access-control-allow-origin")
	if len(origins) == 0 {
		return ""
	}
	target, _ := url.Parse(s.address)
	own := ""
	if target != nil && target.Host != "" {
		own = target.Scheme + "://" + strings.ToLower(target.Host)
	}
	var notes []string
	permissive := false
	for _, o := range origins {
		switch p := originPattern(o); {
		case p == "*":
			permissive = true
			notes = append(notes, "wildcard origin")
		case p == "null":
			permissive = true
			notes = append(notes, "null origin trusted")
		case p == "{origin}":
			permissive = true
			notes = append(notes, "malformed allow-origin")
		case p == own:
			// the app's own origin: nothing cross-origin is trusted
		case strings.Contains(p, "://*."):
			permissive = true
			notes = append(notes, "wildcard subdomain trusted: "+p)
		default:
			permissive = true
			notes = append(notes, "cross-origin trusted: "+p)
		}
	}
	if !permissive {
		return ""
	}
	if len(origins) > 1 {
		notes = append(notes, "multiple allow-origin values")
	}
	credentials := slices.ContainsFunc(h["access-control-allow-credentials"], func(v string) bool {
		return strings.EqualFold(strings.TrimSpace(v), "true")
	})
	if credentials && slices.Contains(notes, "wildcard origin") {
		notes = append(notes, "credentials allowed with wildcard (browsers reject credentialed reads; still check unauthenticated or internal data)")
	} else if credentials {
		notes = append(notes, "credentials allowed")
	}
	var exposed []string
	for _, name := range corsList(h, "access-control-expose-headers") {
		if slices.Contains(corsSensitive, strings.ToLower(name)) {
			exposed = append(exposed, name)
		}
	}
	if len(exposed) > 0 {
		notes = append(notes, "sensitive headers exposed: "+strings.Join(exposed, ", "))
	}
	for _, name := range corsList(h, "access-control-allow-headers") {
		if strings.EqualFold(name, "authorization") {
			notes = append(notes, "Authorization header allowed cross-origin")
		}
	}
	var methods []string
	for _, m := range corsList(h, "access-control-allow-methods") {
		if slices.Contains([]string{"PUT", "PATCH", "DELETE"}, strings.ToUpper(m)) {
			methods = append(methods, strings.ToUpper(m))
		}
	}
	if len(methods) > 0 {
		notes = append(notes, "state-changing methods allowed cross-origin: "+strings.Join(methods, ", "))
	}
	for _, v := range h["access-control-max-age"] {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 86400 {
			notes = append(notes, "preflight cached for "+strconv.Itoa(n)+"s")
		}
	}
	specific := slices.ContainsFunc(notes, func(n string) bool {
		return strings.HasPrefix(n, "cross-origin trusted:") || strings.HasPrefix(n, "wildcard subdomain trusted:")
	})
	vary := corsList(h, "vary")
	if specific && !slices.ContainsFunc(vary, func(v string) bool {
		return strings.EqualFold(v, "origin") || v == "*"
	}) {
		notes = append(notes, "no Vary: Origin (a cache may serve this answer to other origins)")
	}
	return corsEndpoint(s.address) + "  " + strings.Join(notes, "; ")
}

// corsNote names the CORS leads in answers already collected; "" when there are none.
func corsNote(seen []corsSeen) string {
	var leads []string
	for _, s := range seen {
		if lead := corsLead(s); lead != "" && !slices.Contains(leads, lead) {
			leads = append(leads, lead)
		}
	}
	if len(leads) == 0 {
		return ""
	}
	sort.Strings(leads)
	if len(leads) > 12 {
		leads = leads[:12]
	}
	return "\n\n[osm] CORS leads (leads, not findings; load \"cors-misconfiguration\", prove only with an origin and account you own):\n- " +
		strings.Join(leads, "\n- ")
}
