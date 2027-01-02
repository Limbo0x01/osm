package tools

import (
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// Race leads: once-only actions spotted in traffic already collected, named
// for the model. Nothing extra is requested here; proving one means sending
// the same request in parallel, on the tester's own account.

const raceMost = 12

// raceWords: path words for actions that may happen only once, or only so
// often, so firing them in parallel can overrun the limit.
var raceWords = map[string]bool{
	"redeem": true, "coupon": true, "voucher": true, "giftcard": true,
	"transfer": true, "withdraw": true, "withdrawal": true, "payout": true,
	"vote": true, "claim": true, "trial": true, "invite": true,
	"otp": true, "points": true, "reward": true, "rewards": true,
	"bonus": true, "spin": true,
	"refund": true, "exchange": true, "convert": true, "topup": true,
}

func raceWordsIn(u *url.URL) []string {
	var hits []string
	for _, w := range pathWords(u.Path) {
		if raceWords[w] && !slices.Contains(hits, w) {
			hits = append(hits, w)
		}
	}
	return hits
}

// raceLead: one line when a write request hits a once-only action. "" when quiet.
func raceLead(method, rawURL string) string {
	if method = strings.ToUpper(strings.TrimSpace(method)); method == "" || method == "GET" || method == "HEAD" {
		return ""
	}
	u, err := url.Parse(rawURL)
	if err != nil || redirectAddress(u) == "" {
		return ""
	}
	hits := raceWordsIn(u)
	if len(hits) == 0 {
		return ""
	}
	return method + " " + redirectAddress(u) + "  once-only action (" + strings.Join(hits, ",") + ")"
}

var raceAPI = regexp.MustCompile(`(?i)/(api|rest|v\d{1,2})/`)

// raceLeads scans collected addresses. Their method isn't known, so only API addresses count: /trial is a page to read.
func raceLeads(addresses []string) []string {
	var out []string
	for _, a := range addresses {
		if u, err := url.Parse(a); err == nil && raceAPI.MatchString(u.Path) {
			if lead := raceLead("POST", a); lead != "" {
				out = append(out, strings.TrimPrefix(lead, "POST "))
			}
		}
	}
	return out
}

// raceNote is the note appended to crawl/request output, "" when quiet.
func raceNote(leads []string) string {
	slices.Sort(leads)
	leads = slices.Compact(leads)
	if len(leads) > raceMost {
		leads = leads[:raceMost]
	}
	if len(leads) == 0 {
		return ""
	}
	return "\n[osm] Race leads (leads, not findings; load \"race-condition\", prove only on your own account: send the same request in parallel a small number of times and check whether the once-only limit overran - coupon counted twice, balance or points moved more than once; keep it small and stop at proof):\n  " + strings.Join(leads, "\n  ")
}
