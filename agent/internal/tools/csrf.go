package tools

import (
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// CSRF leads: state-changing forms and links osm already collected, named for the model.
// Nothing is submitted, no extra request is sent, and no cookie or token value is shown.

type csrfForm struct {
	Method, Action string
	Fields         []string
}

var (
	// a field whose name says it carries the anti-CSRF token
	csrfFieldRE = regexp.MustCompile(`(?i)(csrf|xsrf|authenticity_token|antiforgery|requestverificationtoken|^_token$|^nonce$)`)
	// words in an address that say a GET changes something
	csrfVerbRE = regexp.MustCompile(`(?i)\b(delete|remove|destroy|update|change|transfer|approve|reject|logout|signout|unsubscribe|cancel|disable|enable|create|add|edit|save|reset|revoke|deactivate|wipe|purge|drop|clear|seed|populate|flush|shutdown|reboot|restart)\b`)
	// a cookie whose name says it carries the login
	sessionCookieRE = regexp.MustCompile(`(?i)(session|sid|auth|login|phpsessid|jsessionid|connect\.sid|asp\.net)`)
)

// csrfWords splits an address into words, so /orders/delete/3 and deleteOrder both read as verbs.
func csrfWords(s string) string {
	var b strings.Builder
	for i, r := range s {
		switch {
		case r >= 'A' && r <= 'Z' && i > 0:
			b.WriteByte(' ')
			b.WriteRune(r)
		case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9':
			b.WriteRune(r)
		default:
			b.WriteByte(' ')
		}
	}
	return b.String()
}

func csrfAddress(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Host + u.Path // no query: values there may be secrets
}

func csrfLeads(forms []csrfForm, links []string, responses ...string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(lead string) {
		if lead != "" && !seen[lead] && len(out) < 12 {
			seen[lead] = true
			out = append(out, lead)
		}
	}
	for _, f := range forms {
		method := strings.ToUpper(strings.TrimSpace(f.Method))
		if method == "" {
			method = "GET"
		}
		addr := csrfAddress(f.Action)
		if addr == "" {
			continue
		}
		token := slices.ContainsFunc(f.Fields, csrfFieldRE.MatchString)
		switch {
		case method != "GET" && method != "HEAD" && !token:
			// a search box changes nothing; everything else that posts without a token is a lead
			if strings.Contains(strings.ToLower(f.Action), "search") && len(f.Fields) <= 2 {
				continue
			}
			add(method + " " + addr + "  form with no anti-CSRF token field")
		case method == "GET" && csrfVerbRE.MatchString(csrfWords(f.Action)):
			add("GET " + addr + "  form whose address says it changes something")
		}
	}
	for _, l := range links { // links the crawl held back: a GET that says it changes something
		if addr := csrfAddress(l); addr != "" && csrfVerbRE.MatchString(csrfWords(l)) {
			add("GET " + addr + "  link whose address says it changes something")
		}
	}
	for _, r := range responses {
		for _, line := range strings.Split(strings.ReplaceAll(r, "\r\n", "\n"), "\n") {
			name, rest, ok := strings.Cut(line, ":")
			if !ok || !strings.EqualFold(strings.TrimSpace(name), "set-cookie") {
				continue
			}
			cookie, attrs, _ := strings.Cut(strings.TrimSpace(rest), ";")
			cname, _, _ := strings.Cut(cookie, "=")
			cname = strings.TrimSpace(cname)
			if cname == "" || !sessionCookieRE.MatchString(cname) {
				continue
			}
			switch low := strings.ToLower(attrs); {
			case strings.Contains(low, "samesite=none"):
				add("cookie " + cname + "  SameSite=None: sent on cross-site requests")
			case !strings.Contains(low, "samesite="):
				add("cookie " + cname + "  no SameSite attribute (defaults to Lax; a top-level GET still carries it)")
			}
		}
	}
	return out
}

func csrfNote(forms []csrfForm, links []string, responses ...string) string {
	leads := csrfLeads(forms, links, responses...)
	if len(leads) == 0 {
		return ""
	}
	return "\n[osm] CSRF leads (leads, not findings; load \"cross-site-request-forgery\", prove with your own accounts only: drop the token or send the form cross-site, confirm the state really changed, then put it back):\n  " + strings.Join(leads, "\n  ")
}
