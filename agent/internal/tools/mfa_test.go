package tools

import (
	"strings"
	"testing"
)

func TestMFALead(t *testing.T) {
	for _, u := range []string{
		"https://app.example.com/auth/mfa/verify",
		"https://app.example.com/api/2fa/validate",
		"https://app.example.com/login/otp/check",
	} {
		if mfaLead("POST", u) == "" {
			t.Errorf("no lead for %s", u)
		}
	}
	// tight: a code word alone, or a verify word alone, stays quiet
	for _, u := range []string{
		"https://app.example.com/settings/mfa",
		"https://app.example.com/email/verify",
		"https://app.example.com/about/otp",
		"https://shop.example.com/checkout/confirm",
	} {
		if got := mfaLead("POST", u); got != "" {
			t.Errorf("false positive %q for %s", got, u)
		}
	}
	form := mfaFormLeads("POST", "https://app.example.com/auth/challenge", []string{"otp_code", "username", "code"})
	if len(form) != 1 || !strings.Contains(form[0], "otp_code") {
		t.Errorf("form leads = %v", form)
	}
	if note := mfaNote(nil); note != "" {
		t.Errorf("expected quiet, got %q", note)
	}
}
