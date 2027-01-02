package tools

import (
	"strings"
	"testing"
)

func TestRaceLead(t *testing.T) {
	lead := raceLead("POST", "https://shop.example.com/api/coupon/redeem?code=SECRET")
	if !strings.Contains(lead, "once-only action (coupon,redeem)") {
		t.Errorf("unexpected lead %q", lead)
	}
	if strings.Contains(lead, "SECRET") {
		t.Errorf("value leaked in %q", lead)
	}
	for _, u := range []string{
		"https://bank.example.com/api/transfer",
		"https://app.example.com/rewards/claim",
		"https://app.example.com/auth/otp/verify",
	} {
		if raceLead("POST", u) == "" {
			t.Errorf("no lead for %s", u)
		}
	}
	if got := raceLead("POST", "https://app.example.com/posts/9/like"); got != "" {
		t.Errorf("ordinary like produced %q", got)
	}
	if got := raceLead("GET", "https://shop.example.com/about/team"); got != "" {
		t.Errorf("quiet address produced %q", got)
	}
	if note := raceNote(nil); note != "" {
		t.Errorf("expected quiet, got %q", note)
	}
	if note := raceNote([]string{lead, lead}); strings.Count(note, "once-only action") != 1 {
		t.Errorf("dedupe failed: %q", note)
	}
}
