package tools

import (
	"strings"
	"testing"
)

func TestChainNote(t *testing.T) {
	cases := map[string]string{
		"Stored XSS: a script attacker puts in POST https://acme.test/note runs for victim": "admin view",
		"XSS: a script in the address runs":                                                 "stored field",
		"Server-side request: x makes the target fetch":                                     "internal service",
		"IDOR: attacker can read owner's data":                                              "token field",
		"Missing login check: anyone can read":                                              "read → write",
		"open redirect on acme.test":                                                        "OAuth/reset",
		"CORS misconfig":                                                                    "credentialed API",
		"no rate limit on otp":                                                              "arithmetic",
		"dangling CNAME subdomain":                                                          "cookie scope",
		"cache behavior":                                                                    "unkeyed header",
		"password reset flow":                                                               "reset link",
		"CSRF on settings":                                                                  "stored/self-XSS",
		"JWT accepted":                                                                      "outlive logout",
	}
	for claim, want := range cases {
		if got := chainNote(claim); !strings.Contains(got, want) || !strings.Contains(got, "Chain it") {
			t.Errorf("%q: %q lacks %q", claim, got, want)
		}
	}
	if got := chainNote("a plain page on acme.test"); got != "" {
		t.Errorf("quiet expected, got %q", got)
	}
	// deduped and bounded
	got := chainNote("stored xss ssrf idor access write redirect cors rate subdomain cache reset csrf jwt token")
	if n := strings.Count(got, ";"); n > 4 {
		t.Errorf("unbounded hints: %q", got)
	}
}
