package tools

import (
	"strings"
	"testing"
)

func TestSupabaseLeads(t *testing.T) {
	leads := supabaseLeads([]string{
		"https://abcd.supabase.co/rest/v1/profiles?select=*",
		"https://abcd.supabase.co/rest/v1/rpc/get_stats",
		"https://abcd.supabase.co/auth/v1/settings",
		"https://abcd.supabase.co/storage/v1/object/list/avatars",
		"https://abcd.supabase.co/functions/v1/send-mail",
		"https://example.com/rest/v1/profiles",
		"https://abcd.supabase.co/",
		"https://supabase.co/docs",
	})
	joined := strings.Join(leads, "\n")
	for _, want := range []string{"rest/v1/profiles", "rpc/get_stats", "auth/v1", "storage/v1", "functions/v1/send-mail"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in %q", want, joined)
		}
	}
	if len(leads) != 5 {
		t.Errorf("leads = %v", leads)
	}
	if note := supabaseNote([]string{"https://example.com/about"}); note != "" {
		t.Errorf("noise note: %q", note)
	}
}
