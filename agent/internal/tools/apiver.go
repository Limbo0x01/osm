package tools

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Old API version leads from addresses already collected. A site moves to
// /api/v2 and adds its checks there, while /api/v1 stays alive for old
// clients without them. For a versioned API address this names the older
// versions of the same endpoint worth one comparison request each: same
// account, same path, only the version changed; an older version answering
// with data the current one refuses is the finding. Nothing is requested
// here, and query values are never shown.

var apiVersionRE = regexp.MustCompile(`(?i)^v(\d{1,2})$`)

// apiVerLeads: one lead per versioned endpoint pattern, naming the older
// versions to try. Tight on purpose: the version segment must sit in an
// api-looking path (an "api" segment before it, or a rest/graphql segment),
// be v2 or newer, and have an endpoint after it. A lone /v2 page, a v1
// address, and asset paths stay quiet.
func apiVerLeads(addresses []string) []string {
	seen := map[string]bool{}
	var leads []string
	for _, raw := range addresses {
		if f := strings.Fields(raw); len(f) > 0 {
			raw = f[0]
		} else {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" || assetRE.MatchString(u.Path) {
			continue
		}
		segs := strings.Split(strings.Trim(u.Path, "/"), "/")
		for i, seg := range segs {
			m := apiVersionRE.FindStringSubmatch(seg)
			if m == nil || i == len(segs)-1 {
				continue
			}
			n, _ := strconv.Atoi(m[1])
			if n < 2 || n > 20 {
				continue
			}
			apiLike := false
			for _, before := range segs[:i] {
				switch strings.ToLower(before) {
				case "api", "rest", "graphql", "service", "services":
					apiLike = true
				}
			}
			if !apiLike {
				continue
			}
			var older []string
			for v := n - 1; v >= 1 && len(older) < 3; v-- {
				older = append(older, fmt.Sprintf("v%d", v))
			}
			pattern := u.Host + "/" + strings.Join(segs, "/")
			lead := pattern + "  try " + strings.Join(older, ", ") + " of the same endpoint"
			if !seen[lead] {
				seen[lead] = true
				leads = append(leads, lead)
			}
			break
		}
	}
	slices.Sort(leads)
	if len(leads) > 12 {
		leads = leads[:12]
	}
	return leads
}

func apiVerNote(addresses []string) string {
	leads := apiVerLeads(addresses)
	if len(leads) == 0 {
		return ""
	}
	return "\n[osm] Old API versions: the checks often live in the newest version while an older one stays alive for old clients. One comparison request each, same account and path, only the version changed; an older version answering with data the current one refuses is the finding:\n  " + strings.Join(leads, "\n  ")
}
