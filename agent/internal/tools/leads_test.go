package tools

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// Ordinary traffic that the lead detectors once named. A wrong lead costs the model steps and tokens.
func TestLeadsStayQuiet(t *testing.T) {
	one := func(s ...string) []string { return s }
	for name, got := range map[string]string{
		"login tokens":  massAssignNote(nil, `{"access_token":"x","refresh_token":"y"}`),
		"search":        massAssignLead("POST", "https://s.test/users/search", `{"q":"a"}`),
		"promo code":    oauthNote(one("https://s.test/sale?code=SUMMER")),
		"files to read": uploadNote(one("https://s.test/media/logo.png", "https://s.test/files/terms.pdf", "https://s.test/avatar/me.png"), nil),
		"orders page":   priceLead("GET", "https://s.test/orders", ""),
		"trial page":    raceNote(raceLeads(one("https://s.test/trial", "https://s.test/help/points"))) + raceLead("GET", "https://s.test/api/vote"),
		"page number":   strings.Join(minedLeads(one("https://s.test/blog/page/10"), one(`{"theme":{"id":10}}`)), ""),
		"flag and name": strings.Join(minedLeads(one("https://s.test/x/true", "https://s.test/admin"), one(`{"user":true,"id":null,"owner":"admin"}`)), ""),
		"order ids":     workflowNote(workflowLeads(one("https://s.test/order/1", "https://s.test/order/2"))),
	} {
		if got != "" {
			t.Errorf("%s: %q", name, got)
		}
	}
}

func TestLeadsStillSpeak(t *testing.T) {
	var orders []string
	for i := range 15 {
		orders = append(orders, fmt.Sprintf("https://s.test/api/v2/orders/%d", 500+i))
	}
	for _, c := range []struct{ got, want string }{
		{strings.Join(apiVerLeads(append(orders, "https://s.test/api/v2/users/me")), "|"), "s.test/api/v2/orders/{id}  try v1 of the same endpoint|s.test/api/v2/users/me  try v1 of the same endpoint"},
		{strings.Join(minedLeads([]string{"https://s.test/users/77/orders/501"}, []string{`{"id":501}`}), "|"), "s.test/users/{id}/orders/{id}  id produced by an answer (id)"},
		{strings.Join(raceLeads([]string{"https://s.test/api/coupon/redeem"}), "|"), "s.test/api/coupon/redeem  once-only action (coupon,redeem)"},
		{strings.Join(workflowLeads([]string{"https://s.test/checkout/1", "https://s.test/checkout/2"}), "|"), "s.test/checkout/{n}  steps seen: 1,2"},
		{strings.Join(sensitiveFields(`{"access_token":"x","password_hash":"y"}`), "|"), "password_hash"},
	} {
		if c.got != c.want {
			t.Errorf("got  %q\nwant %q", c.got, c.want)
		}
	}
	if lead := massAssignFormLead("POST", "https://s.test/account", []string{"role(hidden)", "name"}); !strings.Contains(lead, "fields role,name; try adding isAdmin") {
		t.Errorf("hidden field: %q", lead)
	}
}

func TestCoverageLedger(t *testing.T) {
	tl := &Tools{Extra: &Extra{Memory: filepath.Join(t.TempDir(), "notes.md")}}
	tested := []string{"https://s.test/profile?user_id=9", "https://s.test/api/orders/501"}
	for _, u := range tested {
		tl.recordAccessCoverage(u, false)
	}
	if left := coverageNext(tested, readCoverage(tl.coverageFile()), nil); len(left) > 0 {
		t.Errorf("still untested: %+v", left)
	}
	path := filepath.Join(t.TempDir(), "coverage.jsonl")
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Go(func() { recordCoverage(path, coverageRecord{Pattern: fmt.Sprint(i)}) })
	}
	wg.Wait()
	if n := len(readCoverage(path)); n != 40 {
		t.Errorf("%d of 40 parallel records kept", n)
	}
}

func TestRedirectProofCounts(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/home", 302) }))
	defer srv.Close()
	tl := newTools(t, true)
	tl.Extra = &Extra{Memory: filepath.Join(t.TempDir(), "notes.md")}
	call(tl, "load", map[string]string{"name": "proofs"})
	out := call(tl, "prove_injection", map[string]string{"kind": "redirect", "account": "anonymous", "method": "GET", "url": srv.URL + "/go?next={{osm}}"}).Out
	if left := coverageNext([]string{srv.URL + "/go?next=/a"}, readCoverage(tl.coverageFile()), nil); len(left) > 0 {
		t.Errorf("still untested: %+v\n%s", left, out)
	}
}
