package tools

import (
	"strings"
	"testing"
)

func TestSSRFLeads(t *testing.T) {
	leads := ssrfLeads([]string{
		"https://acme.test/preview?url=https://example.org/a&token=secretvalue",
		"https://acme.test/api/import",
		"https://acme.test/settings?webhook=",
		"https://acme.test/search?q=shoes&next=/home",
		"https://acme.test/about",
		"https://acme.test/item?url=shoes",
		"https://acme.test/proxy/fetch?image_url=https%3A%2F%2Fexample.org%2Fx.png",
	})
	joined := strings.Join(leads, "\n")
	for _, want := range []string{
		"acme.test/preview?url={url}",
		"acme.test/api/import  endpoint whose job is fetching (import)",
		"acme.test/settings?webhook={url}",
		"acme.test/proxy/fetch?image_url={url}",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in:\n%s", want, joined)
		}
	}
	for _, bad := range []string{"secretvalue", "shoes", "/home", "acme.test/about", "acme.test/item"} {
		if strings.Contains(joined, bad) {
			t.Errorf("noise or value leaked %q in:\n%s", bad, joined)
		}
	}
	if got := ssrfLeads([]string{"https://acme.test/about", "not a url"}); len(got) != 0 {
		t.Errorf("quiet when nothing: %v", got)
	}
}

func TestSSRFBodyFields(t *testing.T) {
	got := ssrfBodyFields(`{"webhook_url":"https://example.org/hook","name":"x","items":[{"imageUrl":"https://example.org/i.png"}],"nested":{"callback":""},"plain_url":"shoes","note":"url"}`)
	want := "items[].imageUrl,nested.callback,webhook_url"
	if strings.Join(got, ",") != want {
		t.Errorf("json: got %v want %s", got, want)
	}
	got = ssrfBodyFields("feed_url=https%3A%2F%2Fexample.org%2Frss&name=bob")
	if strings.Join(got, ",") != "feed_url" {
		t.Errorf("form: got %v", got)
	}
	for _, bad := range []string{"", "hello", `{"name":"webhook"}`, "{broken", "name=bob"} {
		if f := ssrfBodyFields(bad); len(f) != 0 {
			t.Errorf("%q: got %v", bad, f)
		}
	}
	leads := ssrfBodyLeads("POST", "https://acme.test/api/hooks?token=secretvalue", `{"webhook":"https://example.org/h"}`)
	if len(leads) != 1 || !strings.Contains(leads[0], "POST acme.test/api/hooks") || !strings.Contains(leads[0], "webhook={url}") {
		t.Errorf("leads %v", leads)
	}
	if strings.Contains(strings.Join(leads, " "), "secret") || strings.Contains(strings.Join(leads, " "), "example.org") {
		t.Errorf("values leaked: %v", leads)
	}
	fl := ssrfFormLeads("POST", "https://acme.test/import", []string{"name", "source_url", "ref(hidden)"})
	if len(fl) != 1 || !strings.Contains(fl[0], "form field source_url={url}") {
		t.Errorf("form leads %v", fl)
	}
	note := ssrfNote(nil, leads)
	if !strings.Contains(note, "SSRF leads") || !strings.Contains(note, "callback address you own") {
		t.Errorf("note:\n%s", note)
	}
	if ssrfNote([]string{"https://acme.test/about"}, nil) != "" {
		t.Error("quiet when nothing")
	}
}
