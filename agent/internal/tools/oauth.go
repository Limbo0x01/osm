package tools

import (
	"net/url"
	"slices"
	"strings"
)

// OAuth leads: authorization flows osm already saw, named for the model with
// the weak points worth checking first. Nothing extra is requested, and no
// parameter value (code, token, client id, state) is ever shown.

const oauthMost = 12

// oauthWords: path words of an address that a login comes back to.
var oauthWords = map[string]bool{"callback": true, "cb": true, "oauth": true, "oauth2": true, "oidc": true, "sso": true, "auth": true, "signin": true}

// oauthLeads notices OAuth/OIDC authorization and callback addresses among
// addresses osm already collected.
func oauthLeads(addresses []string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(lead string) {
		if lead != "" && !seen[lead] && len(out) < oauthMost {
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
		q := u.Query()
		words := pathWords(u.Path)
		authorize := false
		for _, w := range words {
			if w == "authorize" || w == "authorization" {
				authorize = true
			}
		}
		if q.Has("response_type") && q.Has("client_id") {
			authorize = true
		}
		if strings.HasSuffix(strings.ToLower(u.Path), "/.well-known/openid-configuration") ||
			strings.HasSuffix(strings.ToLower(u.Path), "/.well-known/oauth-authorization-server") {
			add(addr + "  discovery document: read the endpoints and supported response types from it")
			continue
		}
		if authorize {
			var flags []string
			rt := strings.ToLower(q.Get("response_type"))
			if strings.Contains(rt, "token") || strings.Contains(rt, "id_token") {
				flags = append(flags, "implicit flow: the token comes back in the address, where logs and scripts can read it")
			}
			if !q.Has("state") {
				flags = append(flags, "no state: try dropping/changing it and using one account's code in the other's session (login CSRF)")
			}
			if strings.Contains(rt, "code") && !q.Has("code_challenge") {
				flags = append(flags, "code flow without PKCE: try reusing the code, and with another client_id or redirect_uri at /token")
			}
			if q.Has("redirect_uri") {
				flags = append(flags, "redirect_uri is caller-chosen: try one change at a time (other host, suffix, @, ../, extra path, duplicate parameter) and see where the code is sent")
			}
			if len(flags) == 0 {
				flags = append(flags, "authorization flow: check redirect_uri strictness, state binding and code reuse")
			}
			add(addr + "  OAuth authorization: " + strings.Join(flags, "; "))
			continue
		}
		// Callback carrying a code or token: names only, values hidden.
		frag, _ := url.ParseQuery(u.Fragment)
		callback := q.Has("state") || frag.Has("state") || slices.ContainsFunc(words, func(w string) bool { return oauthWords[w] })
		for _, name := range []string{"code", "access_token", "id_token"} {
			if name == "code" && !callback {
				continue // a promo code, a country code
			}
			if q.Has(name) {
				add(addr + "?" + name + "={hidden}  callback carries it in the address: check it is single-use, short-lived and bound to the session that started the flow")
			} else if frag.Has(name) {
				add(addr + "#" + name + "={hidden}  callback carries it in the fragment: any script on that page can read it")
			}
		}
	}
	slices.Sort(out)
	return out
}

// oauthNote is the note appended to crawl/request output, "" when quiet.
func oauthNote(addresses []string) string {
	leads := oauthLeads(addresses)
	if len(leads) == 0 {
		return ""
	}
	return "\n[osm] OAuth leads (leads, not findings; load \"oauth\", prove only with two accounts of your own and an address you own):\n  " + strings.Join(leads, "\n  ")
}
