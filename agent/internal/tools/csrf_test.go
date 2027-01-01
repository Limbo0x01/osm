package tools

import (
	"strings"
	"testing"
)

func TestCSRFLeads(t *testing.T) {
	forms := []csrfForm{
		{"POST", "https://acme.test/settings/email?next=secret-value", []string{"email"}},
		{"POST", "https://acme.test/settings/name", []string{"name", "csrf_token"}},
		{"POST", "https://acme.test/login", []string{"user", "authenticity_token"}},
		{"POST", "https://acme.test/search", []string{"q"}},
		{"GET", "https://acme.test/orders/delete/3", []string{"id"}},
		{"GET", "https://acme.test/search", []string{"q"}},
		{"POST", "https://acme.test/transfer", []string{"amount", "_token"}},
	}
	links := []string{"https://acme.test/logout", "https://acme.test/about", "https://acme.test/deleteOrder?id=9"}
	responses := []string{"HTTP/1.1 200 OK\r\nSet-Cookie: sessionid=secret-value; Path=/; SameSite=None; Secure\r\nSet-Cookie: prefs=dark; Path=/\r\nSet-Cookie: auth_token=secret-value; Path=/; SameSite=Strict\r\n\r\nbody"}
	leads := csrfLeads(forms, links, responses...)
	joined := strings.Join(leads, "\n")
	for _, want := range []string{
		"POST acme.test/settings/email  form with no anti-CSRF token field",
		"GET acme.test/orders/delete/3",
		"GET acme.test/logout",
		"GET acme.test/deleteOrder",
		"cookie sessionid  SameSite=None",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in:\n%s", want, joined)
		}
	}
	for _, unwanted := range []string{"settings/name", "login", "search", "transfer", "about", "prefs", "auth_token", "secret-value", "next="} {
		if strings.Contains(joined, unwanted) {
			t.Errorf("unexpected %q in:\n%s", unwanted, joined)
		}
	}
	if note := csrfNote(nil, nil); note != "" {
		t.Errorf("quiet when nothing, got %q", note)
	}
	// a session cookie with no SameSite attribute is named, value never shown
	leads = csrfLeads(nil, nil, "HTTP/1.1 200 OK\nSet-Cookie: PHPSESSID=secret-value; Path=/\n\n")
	if len(leads) != 1 || !strings.Contains(leads[0], "PHPSESSID") || strings.Contains(leads[0], "secret-value") {
		t.Errorf("no-SameSite lead wrong: %v", leads)
	}
}
