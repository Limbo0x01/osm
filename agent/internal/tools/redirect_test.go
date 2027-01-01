package tools

import (
	"strings"
	"testing"
)

func TestRedirectLeads(t *testing.T) {
	leads := redirectLeads([]string{
		"https://acme.test/login?next=/dashboard&token=secretvalue",
		"https://acme.test/out?url=https://other.test/landing",
		"https://acme.test/go?returnUrl=%2f%2fother.test%2fx",
		"https://acme.test/oauth/authorize?redirect_uri=https://acme.test/cb",
		"https://acme.test/redirect?to=/home",
		"https://acme.test/about?url=shoes",
		"https://acme.test/search?q=next",
		"https://acme.test/plain",
	})
	joined := strings.Join(leads, "\n")
	for _, want := range []string{
		"acme.test/login?next={url}",
		"(sign-in/out flow)",
		"acme.test/out?url={url}",
		"(value already points off-site)",
		"acme.test/go?returnUrl={url}",
		"acme.test/oauth/authorize?redirect_uri={url}",
		"endpoint whose job is sending you onward (redirect)",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in:\n%s", want, joined)
		}
	}
	for _, bad := range []string{"secretvalue", "other.test", "shoes", "acme.test/about", "acme.test/search", "acme.test/plain"} {
		if strings.Contains(joined, bad) {
			t.Errorf("leaked/noise %q in:\n%s", bad, joined)
		}
	}
	if redirectNote([]string{"https://acme.test/about"}, nil) != "" {
		t.Error("note should be quiet when nothing")
	}
	note := redirectNote([]string{"https://acme.test/login?next=/x"}, nil)
	if !strings.Contains(note, "Open-redirect leads") || !strings.Contains(note, "address you own") {
		t.Errorf("bad note: %s", note)
	}
}

func TestRedirectBodyFields(t *testing.T) {
	fields := redirectBodyFields(`{"next":"/home","nested":{"returnUrl":"https://other.test/"},"items":[{"goto":"/x"}],"url":"shoes","link":"https://other.test/"}`, "acme.test")
	joined := strings.Join(fields, ",")
	for _, want := range []string{"next", "nested.returnUrl", "items[].goto", "link"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in %s", want, joined)
		}
	}
	if strings.Contains(joined, "url") && !strings.Contains(joined, "returnUrl") {
		t.Errorf("weak url=shoes should stay quiet: %s", joined)
	}
	form := redirectBodyFields("continue=/home&name=bob&token=secretvalue", "acme.test")
	if len(form) != 1 || form[0] != "continue" {
		t.Errorf("form fields = %v", form)
	}
	if got := redirectBodyFields("not a body at all", "acme.test"); len(got) != 0 {
		t.Errorf("plain text = %v", got)
	}
	leads := redirectBodyLeads("POST", "https://acme.test/login?token=secretvalue", `{"next":"/home"}`)
	if len(leads) != 1 || strings.Contains(leads[0], "secretvalue") {
		t.Errorf("body leads = %v", leads)
	}
	formLeads := redirectFormLeads("post", "https://acme.test/login", []string{"next(hidden)", "email", "password"})
	if len(formLeads) != 1 || !strings.Contains(formLeads[0], "form field next={url}") {
		t.Errorf("form leads = %v", formLeads)
	}
}

func TestOffSite(t *testing.T) {
	for _, v := range []string{
		"https://other.test/x", "//other.test/x", "/\\other.test/x",
		"%2f%2fother.test/x", "https%3a%2f%2fother.test/x",
		"javascript:alert(1)", "data:text/html,x",
	} {
		if !offSite(v, "acme.test") {
			t.Errorf("offSite(%q) = false", v)
		}
	}
	for _, v := range []string{"/dashboard", "https://acme.test/home", "shoes", ""} {
		if offSite(v, "acme.test") {
			t.Errorf("offSite(%q) = true", v)
		}
	}
}
