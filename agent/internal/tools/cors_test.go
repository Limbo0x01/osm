package tools

import (
	"strings"
	"testing"
)

func TestCORSLeads(t *testing.T) {
	answer := func(headers string) string { return "HTTP/1.1 200 OK\r\n" + headers + "\r\n\r\n{}" }
	note := corsNote([]corsSeen{
		{"https://acme.test/api/me?token=secret-value", answer("Access-Control-Allow-Origin: *\r\nAccess-Control-Allow-Credentials: true\r\nAccess-Control-Expose-Headers: Authorization, X-Total\r\nAccess-Control-Max-Age: 86400")},
		{"https://acme.test/api/null", answer("Access-Control-Allow-Origin: null\r\nAccess-Control-Allow-Credentials: true")},
		{"https://acme.test/api/reflected", answer("Access-Control-Allow-Origin: https://user:secret-value@other.test/path?token=secret-value\r\nAccess-Control-Allow-Credentials: true\r\nAccess-Control-Allow-Headers: Authorization, Content-Type\r\nAccess-Control-Allow-Methods: GET, DELETE")},
		{"https://acme.test/api/sub", answer("Access-Control-Allow-Origin: https://*.acme.test\r\nVary: Origin")},
		{"https://acme.test/api/own", answer("Access-Control-Allow-Origin: https://acme.test\r\nAccess-Control-Allow-Credentials: true")},
		{"https://acme.test/api/none", answer("Content-Type: application/json")},
		{"https://acme.test/api/credentials-only", answer("Access-Control-Allow-Credentials: true")},
		// the same lead twice is named once
		{"https://acme.test/api/null", answer("Access-Control-Allow-Origin: null\r\nAccess-Control-Allow-Credentials: true")},
	})
	for _, want := range []string{
		"cors-misconfiguration",
		"acme.test/api/me  wildcard origin; credentials allowed with wildcard",
		"sensitive headers exposed: Authorization",
		"preflight cached for 86400s",
		"acme.test/api/null  null origin trusted; credentials allowed",
		"cross-origin trusted: https://other.test",
		"Authorization header allowed cross-origin",
		"state-changing methods allowed cross-origin: DELETE",
		"no Vary: Origin",
		"wildcard subdomain trusted: https://*.acme.test",
	} {
		if !strings.Contains(note, want) {
			t.Errorf("missing %q in:\n%s", want, note)
		}
	}
	for _, unwanted := range []string{"secret-value", "api/own", "api/none", "credentials-only"} {
		if strings.Contains(note, unwanted) {
			t.Errorf("note leaks or flags %q:\n%s", unwanted, note)
		}
	}
	if strings.Count(note, "api/null") != 1 {
		t.Errorf("lead not deduped:\n%s", note)
	}
	if got := corsNote([]corsSeen{{"https://acme.test/", answer("Content-Type: text/html")}}); got != "" {
		t.Errorf("quiet answer gave a note: %q", got)
	}
}
