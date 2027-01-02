package tools

import (
	"strings"
	"testing"
)

func TestAPIVerLeads(t *testing.T) {
	leads := apiVerLeads([]string{
		"https://shop.example.com/api/v2/orders/501",
		"https://shop.example.com/api/v3/users/me",
		"https://shop.example.com/rest/v2/cart",
		"https://shop.example.com/api/v1/orders/501",
		"https://shop.example.com/v2/about",
		"https://shop.example.com/blog/v2",
		"https://shop.example.com/assets/v2/app.js",
		"https://shop.example.com/api/v2",
	})
	joined := strings.Join(leads, "\n")
	for _, want := range []string{"api/v2/orders/{id}  try v1", "api/v3/users/me  try v2, v1", "rest/v2/cart  try v1"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in %q", want, joined)
		}
	}
	if len(leads) != 3 {
		t.Errorf("leads = %v", leads)
	}
	if note := apiVerNote([]string{"https://shop.example.com/about"}); note != "" {
		t.Errorf("noise note: %q", note)
	}
}
