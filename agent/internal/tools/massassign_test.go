package tools

import (
	"strings"
	"testing"
)

func TestSensitiveFieldsNamesOnly(t *testing.T) {
	got := sensitiveFields(`{"id":1,"name":"x","password_hash":"$2b$secret","salary":9000,"profile":{"api_key":"k","dob":"1990-01-01"}}`)
	if strings.Join(got, ",") != "api_key,dob,password_hash,salary" {
		t.Fatalf("sensitiveFields = %v", got)
	}
	if got := sensitiveFields(`{"id":1,"name":"x","email":"a@b.c"}`); len(got) != 0 {
		t.Fatalf("clean answer flagged: %v", got)
	}
}

func TestMassAssignLead(t *testing.T) {
	lead := massAssignLead("PATCH", "https://acme.test/api/profile", `{"name":"sa3d","email":"a@b.c"}`)
	for _, want := range []string{"PATCH acme.test/api/profile", "body fields email,name", "try adding role,isAdmin,account_type"} {
		if !strings.Contains(lead, want) {
			t.Fatalf("lead %q missing %q", lead, want)
		}
	}
	if strings.Contains(lead, "sa3d") || strings.Contains(lead, "a@b.c") {
		t.Fatalf("lead leaks values: %q", lead)
	}
	// fields already present are not suggested again
	lead = massAssignLead("POST", "https://acme.test/settings", "name=x&role=admin&verified=1")
	if try := lead[strings.Index(lead, "try adding"):]; strings.Contains(try, "role") || strings.Contains(try, "verified") {
		t.Fatalf("lead resuggests present fields: %q", lead)
	}
	// reads, searches and empty bodies stay quiet
	for _, tc := range [][3]string{
		{"GET", "https://acme.test/api/profile", `{"name":"x"}`},
		{"POST", "https://acme.test/search", `{"q":"shoes","page":2}`},
		{"POST", "https://acme.test/api/profile", ""},
		{"DELETE", "https://acme.test/api/profile", `{"name":"x"}`},
	} {
		if got := massAssignLead(tc[0], tc[1], tc[2]); got != "" {
			t.Fatalf("massAssignLead(%v) = %q, want quiet", tc, got)
		}
	}
	// an object endpoint counts even without a benign field name
	if got := massAssignLead("PUT", "https://acme.test/api/orders/9", `{"status":"open"}`); got == "" {
		t.Fatal("order write not flagged")
	}
	// a crawled profile form counts too
	if got := massAssignFormLead("post", "https://acme.test/account", []string{"name", "phone"}); got == "" {
		t.Fatal("profile form not flagged")
	}
}

func TestMassAssignNote(t *testing.T) {
	note := massAssignNote(
		[]string{massAssignLead("PATCH", "https://acme.test/api/profile", `{"name":"x"}`)},
		`{"id":1,"refresh_token":"abc","name":"x"}`)
	for _, want := range []string{"Mass-assignment", "try adding role", "sensitive fields (refresh_token)"} {
		if !strings.Contains(note, want) {
			t.Fatalf("note missing %q:\n%s", want, note)
		}
	}
	if strings.Contains(note, "abc") {
		t.Fatalf("note leaks a value:\n%s", note)
	}
	if got := massAssignNote(nil, `{"id":1,"name":"x"}`); got != "" {
		t.Fatalf("quiet note = %q", got)
	}
}
