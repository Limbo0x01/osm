package tools

import (
	"strings"
	"testing"
)

func TestIDORLeads(t *testing.T) {
	leads := idorLeads([]string{
		"https://acme.test/orders/123",
		"https://acme.test/orders/456", // same pattern: deduped
		"https://acme.test/users/9f2c1a4b-1111-2222-3333-444455556666/profile",
		"https://acme.test/api/invoice?invoice_id=77&valid=1",
		"https://acme.test/search?orderId=5&q=shoes",
		"https://acme.test/news/2026/story",  // a year is not an object
		"https://acme.test/static/app123.js", // an asset
		"https://acme.test/about",            // nothing
		"",
	})
	joined := strings.Join(leads, "\n")
	for _, want := range []string{"acme.test/orders/{id}", "acme.test/users/{id}/profile", "invoice_id={id}", "orderId={id}"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in:\n%s", want, joined)
		}
	}
	for _, bad := range []string{"2026", "app123", "valid"} {
		if strings.Contains(joined, bad) {
			t.Errorf("unexpected %q in:\n%s", bad, joined)
		}
	}
	if len(leads) != 4 {
		t.Errorf("want 4 deduped leads, got %d:\n%s", len(leads), joined)
	}
}

func TestRoleFields(t *testing.T) {
	got := roleFields(`{"id":1,"role":"parent","isAdmin":false,"profile":{"account_type":"free"},"name":"x"}`)
	if strings.Join(got, ",") != "account_type,isAdmin,role" {
		t.Errorf("got %v", got)
	}
	if f := roleFields(`{"name":"role model","title":"admin"}`); len(f) != 0 {
		t.Errorf("values are not fields: %v", f)
	}
}

func TestAccessLeads(t *testing.T) {
	note := accessLeads(nil, `{"role":"parent","next":"/api/orders/42"}`)
	if !strings.Contains(note, "/api/orders/{id}") || !strings.Contains(note, "role") || !strings.Contains(note, "prove_access") {
		t.Errorf("note:\n%s", note)
	}
	if accessLeads([]string{"https://acme.test/about"}) != "" {
		t.Error("quiet when nothing")
	}
}

func TestBodyIDFields(t *testing.T) {
	got := bodyIDFields(`{"order_id":123,"name":"x","items":[{"invoiceId":7},{"note":"y"}],"customer":{"uid":"u1"},"valid":1,"empty_id":"","nested":{"deep":{"account":9}}}`)
	want := "customer.uid,items[].invoiceId,nested.deep.account,order_id"
	if strings.Join(got, ",") != want {
		t.Errorf("json: got %v want %s", got, want)
	}
	got = bodyIDFields("user_id=5&name=bob&orderId=9&valid=1&empty_id=")
	if strings.Join(got, ",") != "orderId,user_id" {
		t.Errorf("form: got %v", got)
	}
	for _, bad := range []string{"", "hello", `{"name":"order_id"}`, "{broken", "name=bob"} {
		if f := bodyIDFields(bad); len(f) != 0 {
			t.Errorf("%q: got %v", bad, f)
		}
	}
	leads := bodyLeads("POST", "https://acme.test/api/checkout?token=secret", `{"order_id":123}`)
	if len(leads) != 1 || !strings.Contains(leads[0], "POST acme.test/api/checkout") || !strings.Contains(leads[0], "order_id={id}") {
		t.Errorf("leads %v", leads)
	}
	if strings.Contains(strings.Join(leads, " "), "123") || strings.Contains(strings.Join(leads, " "), "secret") {
		t.Errorf("values leaked: %v", leads)
	}
	fl := formLeads("POST", "https://acme.test/profile", []string{"name", "user_id", "valid"})
	if len(fl) != 1 || !strings.Contains(fl[0], "form field user_id={id}") {
		t.Errorf("form leads %v", fl)
	}
	note := accessLeadsExtra(nil, leads)
	if !strings.Contains(note, "request bodies") || !strings.Contains(note, "prove_access") {
		t.Errorf("note:\n%s", note)
	}
}
