package tools

import (
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// Password-reset leads: forgot/reset pages and token parameters osm already saw, named for the
// model. Nothing is requested and no token value is shown.

var resetPath = regexp.MustCompile(`(?i)(forgot|reset|recover|password[-_/]?(reset|recovery|forgot)|forgot[-_/]?password)`)

func resetLeads(addresses []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, a := range addresses {
		u, err := url.Parse(a)
		if err != nil || u.Host == "" {
			continue
		}
		kind := ""
		if resetPath.MatchString(u.Path) {
			kind = "reset page"
		}
		for name := range u.Query() {
			ln := strings.ToLower(name)
			if ln == "token" || ln == "reset_token" || ln == "otp" || ln == "code" && resetPath.MatchString(u.Path) {
				kind = "reset token parameter " + name + "={token}"
			}
		}
		if kind == "" {
			continue
		}
		lead := u.Host + u.Path + "  " + kind
		if !seen[lead] {
			seen[lead] = true
			out = append(out, lead)
		}
		if len(out) >= 12 {
			break
		}
	}
	slices.Sort(out)
	return out
}

func resetNote(addresses []string) string {
	leads := resetLeads(addresses)
	if len(leads) == 0 {
		return ""
	}
	return "\n[osm] Password-reset leads (leads, not findings; test only with your own accounts, load \"password-reset\"):\n  " + strings.Join(leads, "\n  ")
}
