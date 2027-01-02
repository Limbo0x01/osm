package tools

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestCoverageNext(t *testing.T) {
	addresses := []string{
		"https://shop.example.com/api/orders/501",
		"https://shop.example.com/api/users/9",
		"https://shop.example.com/search?q=shoes",
		"https://shop.example.com/go?next=/home",
		"https://shop.example.com/about",
		"https://shop.example.com/assets/app.js?v=3",
	}
	next := coverageNext(addresses, nil, nil)
	joined := ""
	for _, c := range next {
		joined += c.Pattern + " " + c.Param + " " + c.Class + "\n"
	}
	for _, want := range []string{"orders/{id}", "users/{id}", "search q xss", "go next open-redirect"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in %q", want, joined)
		}
	}
	if strings.Contains(joined, "about") || strings.Contains(joined, "app.js") {
		t.Errorf("noise in %q", joined)
	}
	// tested tuples fall off the list; a tried-xss attempt counts too
	tested := []coverageRecord{{Pattern: "shop.example.com/api/orders/{id}", Param: "{id}", Class: "access-control", Verdict: "NOT PROVEN"}}
	attempts := []attempt{{Host: "shop.example.com", Path: "/search", Spot: "q", Verdict: "NOT PROVEN"}}
	next = coverageNext(addresses, tested, attempts)
	if len(next) != 2 {
		t.Errorf("next after tested = %v", next)
	}
	// the ledger round-trips and dedupes
	path := filepath.Join(t.TempDir(), "coverage.jsonl")
	recordCoverage(path, tested[0])
	recordCoverage(path, tested[0])
	if got := readCoverage(path); len(got) != 1 {
		t.Errorf("ledger = %v", got)
	}
}
