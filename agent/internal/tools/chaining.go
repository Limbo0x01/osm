package tools

import "strings"

// chainNote: after a confirmed finding, name concrete next steps that could
// turn it into a worse attack path. Pure text from the claim osm already
// proved; no requests, no secrets, deduped and bounded.
func chainNote(claim string) string {
	l := strings.ToLower(claim)
	var hints []string
	add := func(h string) {
		for _, x := range hints {
			if x == h {
				return
			}
		}
		if len(hints) < 4 {
			hints = append(hints, h)
		}
	}
	switch {
	case strings.Contains(l, "stored xss"):
		add("stored XSS + admin view: does it run where an admin or another tenant opens it? Prove with your own second account as victim")
		add("stored XSS + session: can it act in the victim's session (change a harmless field, then put it back)?")
	case strings.Contains(l, "xss"):
		add("XSS + stored field or CSRF: can it be delivered into another user's session instead of only your own link?")
		add("XSS + admin view: does the same value render where an admin reviews it?")
	}
	if strings.Contains(l, "server-side request") || strings.Contains(l, "ssrf") {
		add("SSRF + internal service: what can that server reach that you cannot (metadata, internal admin)? One careful target, only if the program allows it")
		add("SSRF + stored value: is the fetched address stored or reflected where others trust it?")
	}
	if strings.Contains(l, "idor") || strings.Contains(l, "missing login check") || strings.Contains(l, "access") {
		add("read IDOR + token field: does the object carry a reset, invite or API token, or an id that unlocks a write elsewhere?")
		add("read → write: can the ids you can read feed a change endpoint for another account you own?")
	}
	if strings.Contains(l, "can change") || strings.Contains(l, "write") {
		add("write + privilege field: the same endpoint with role or account-type fields on your own account only")
		add("self → other: retest the write against a higher-privilege or cross-tenant object you own")
	}
	if strings.Contains(l, "open redirect") || strings.Contains(l, "redirect") {
		add("open redirect + OAuth/reset: does a trusted flow carry a code or reset token through this redirect?")
	}
	if strings.Contains(l, "cors") {
		add("CORS + credentialed API: chain to the most sensitive endpoint a credentialed cross-origin read can reach")
	}
	if strings.Contains(l, "rate") || strings.Contains(l, "otp") {
		add("rate-limit miss + enumeration: show the arithmetic (space, rate, time), not a real brute force")
	}
	if strings.Contains(l, "subdomain") || strings.Contains(l, "cname") {
		add("subdomain + cookie scope: are session cookies set for the parent domain, so this host can fixate or read them?")
	}
	if strings.Contains(l, "cache") {
		add("cache + unkeyed header: can attacker-chosen content be cached under a victim's URL?")
	}
	if strings.Contains(l, "reset") {
		add("reset + redirect/host trust: where does the reset link point, and who controls that host?")
	}
	if strings.Contains(l, "csrf") {
		add("CSRF + stored/self-XSS: can the forged change store a value that runs in the victim's session?")
	}
	if strings.Contains(l, "jwt") || strings.Contains(l, "token") {
		add("token + logout/expiry: does it outlive logout or a password change on your own account?")
	}
	if len(hints) == 0 {
		return ""
	}
	return "\n[osm] Chain it before reporting it alone: " + strings.Join(hints, "; ") +
		". Prove each link on accounts you own, with the baseline (without this finding, the next step fails)."
}
