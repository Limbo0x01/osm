package tools

import (
	"strings"
	"testing"
)

func TestMinedLeads(t *testing.T) {
	bodies := []string{`{"orders":[{"id":501},{"id":502}],"user_id":"u-99"}`}
	addresses := []string{
		"https://shop.example.com/api/orders/501",
		"https://shop.example.com/profile?user_id=u-99",
		"https://shop.example.com/api/orders/777",
		"https://shop.example.com/about",
	}
	leads := minedLeads(addresses, bodies)
	joined := strings.Join(leads, "\n")
	if len(leads) != 2 {
		t.Fatalf("leads = %v", leads)
	}
	for _, want := range []string{"orders/{id}", "orders[].id", "user_id={id}", "(user_id)"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in %q", want, joined)
		}
	}
	for _, value := range []string{"501", "502", "u-99", "777"} {
		if strings.Contains(joined, value) {
			t.Errorf("value %q leaked in %q", value, joined)
		}
	}
	if got := minedLeads(addresses, nil); got != nil {
		t.Errorf("no answers produced %v", got)
	}
	note := accessLeads(addresses, bodies...)
	if !strings.Contains(note, "id produced by an answer") {
		t.Errorf("access note missing mined lead: %q", note)
	}
}
