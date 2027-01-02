package tools

import (
	"strings"
	"testing"
)

func TestPriceLead(t *testing.T) {
	lead := priceLead("POST", "https://shop.example.com/api/checkout", `{"items":[{"sku":"a","price":1999,"quantity":1}],"coupon_code":"SAVE10","total":1799}`)
	for _, want := range []string{"items[].price", "items[].quantity", "coupon_code", "total"} {
		if !strings.Contains(lead, want) {
			t.Errorf("missing %q in %q", want, lead)
		}
	}
	for _, secret := range []string{"1999", "SAVE10", "1799"} {
		if strings.Contains(lead, secret) {
			t.Errorf("value %q leaked in %q", secret, lead)
		}
	}
	if got := priceLead("GET", "https://shop.example.com/about", ""); got != "" {
		t.Errorf("quiet request produced %q", got)
	}
	if got := priceLead("POST", "https://shop.example.com/api/login", `{"user":"a","pass":"b"}`); got != "" {
		t.Errorf("login produced %q", got)
	}
	form := priceFormLeads("POST", "https://shop.example.com/cart/add", []string{"price(hidden)", "qty", "name"})
	if len(form) != 2 {
		t.Errorf("form leads = %v", form)
	}
	if got := priceLead("POST", "https://shop.example.com/api/search", `{"quantity":2,"currency":"EGP"}`); got != "" {
		t.Errorf("weak fields alone produced %q", got)
	}
	if note := priceNote(nil); note != "" {
		t.Errorf("expected quiet, got %q", note)
	}
	if note := priceNote([]string{lead}); !strings.Contains(note, "Price/coupon leads") {
		t.Errorf("unexpected note %q", note)
	}
}
