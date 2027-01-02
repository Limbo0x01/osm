package tools

import (
	"net/url"
	"slices"
	"strings"
)

// Supabase leads from addresses already collected. The backend-service skill
// holds the playbook and fit.go routes script sightings to it; this note is
// the automatic nudge when a crawl actually meets the project's API, so the
// RLS checks happen instead of being left to memory. Nothing is requested
// here, and no key value is ever shown.

func supabaseLeads(addresses []string) []string {
	seen := map[string]bool{}
	var leads []string
	for _, raw := range addresses {
		if f := strings.Fields(raw); len(f) > 0 {
			raw = f[0]
		} else {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || !strings.HasSuffix(strings.ToLower(u.Host), ".supabase.co") {
			continue
		}
		segs := strings.Split(strings.Trim(u.Path, "/"), "/")
		if len(segs) < 2 || segs[1] != "v1" {
			continue
		}
		lead := ""
		switch segs[0] {
		case "rest":
			if len(segs) >= 3 && segs[2] != "rpc" {
				lead = u.Host + "/rest/v1/" + segs[2] + "  table: read it with the public key only, limit=1 and a count, never the whole table"
			} else if len(segs) >= 4 {
				lead = u.Host + "/rest/v1/rpc/" + segs[3] + "  function: a SECURITY DEFINER one ignores the rules; call only names that read"
			}
		case "auth":
			lead = u.Host + "/auth/v1  is sign-up open, and does a fresh account read more than a stranger?"
		case "storage":
			lead = u.Host + "/storage/v1  list the bucket with the public key, a few names only"
		case "functions":
			if len(segs) >= 3 {
				lead = u.Host + "/functions/v1/" + segs[2] + "  function: without a token, with the public key, as a new user; does it take user_id from the request?"
			}
		}
		if lead != "" && !seen[lead] {
			seen[lead] = true
			leads = append(leads, lead)
		}
	}
	slices.Sort(leads)
	if len(leads) > 12 {
		leads = leads[:12]
	}
	return leads
}

func supabaseNote(addresses []string) string {
	leads := supabaseLeads(addresses)
	if len(leads) == 0 {
		return ""
	}
	return "\n[osm] Supabase: the page talks to a hosted database; the public key is public on purpose and the row rules are the only check. Load the backend-service skill. A service_role key or sb_secret_ in the page skips all rules and is a finding at once. Ask for one row and a count, never the whole table; these hosts must be in scope:\n  " + strings.Join(leads, "\n  ")
}
