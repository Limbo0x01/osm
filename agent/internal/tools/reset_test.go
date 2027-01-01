package tools

import (
	"strings"
	"testing"
)

func TestResetLeads(t *testing.T) {
	leads := resetLeads([]string{
		"https://acme.test/forgot-password",
		"https://acme.test/reset?token=SECRETVALUE",
		"https://acme.test/account/password/reset",
		"https://acme.test/login",
		"https://acme.test/search?q=reset",
		"https://acme.test/forgot-password",
	})
	joined := strings.Join(leads, "\n")
	for _, want := range []string{"acme.test/forgot-password", "reset token parameter token={token}", "acme.test/account/password/reset"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in %q", want, joined)
		}
	}
	if strings.Contains(joined, "SECRETVALUE") || strings.Contains(joined, "login") || strings.Contains(joined, "search") {
		t.Fatalf("leak or noise: %q", joined)
	}
	if resetNote([]string{"https://acme.test/login"}) != "" {
		t.Fatal("quiet when nothing")
	}
}
