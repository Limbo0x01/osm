package tools

import (
	"strings"
	"testing"
)

func TestOAuthLeads(t *testing.T) {
	leads := oauthLeads([]string{
		"https://idp.example.com/oauth2/authorize?response_type=code&client_id=abc123&redirect_uri=https://app.example.com/cb",
		"https://idp.example.com/authorize?response_type=token&client_id=abc123&state=xyz",
		"https://app.example.com/auth/callback?code=secretcode123&state=xyz",
		"https://app.example.com/cb#access_token=secrettoken123",
		"https://idp.example.com/.well-known/openid-configuration",
		"https://app.example.com/products?id=3",
		"https://app.example.com/login?next=/home",
	})
	joined := strings.Join(leads, "\n")
	for _, want := range []string{"no state", "without PKCE", "redirect_uri is caller-chosen", "implicit flow", "callback carries it in the address", "fragment", "discovery document"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in:\n%s", want, joined)
		}
	}
	for _, secret := range []string{"abc123", "secretcode123", "secrettoken123", "xyz"} {
		if strings.Contains(joined, secret) {
			t.Errorf("value %q leaked in:\n%s", secret, joined)
		}
	}
	if strings.Contains(joined, "products") || strings.Contains(joined, "next=") {
		t.Errorf("quiet addresses produced leads:\n%s", joined)
	}
}

func TestOAuthNoteQuiet(t *testing.T) {
	if note := oauthNote([]string{"https://app.example.com/about"}); note != "" {
		t.Errorf("expected quiet, got %q", note)
	}
	note := oauthNote([]string{"https://idp.example.com/authorize?response_type=code&client_id=x&state=y&code_challenge=z&redirect_uri=https://app.example.com/cb"})
	if !strings.Contains(note, "OAuth leads") || !strings.Contains(note, "redirect_uri") {
		t.Errorf("unexpected note %q", note)
	}
	if strings.Contains(note, "no state") || strings.Contains(note, "without PKCE") {
		t.Errorf("hardened flow flagged wrongly: %q", note)
	}
}
