package tools

import (
	"strings"
	"testing"
)

func TestUploadLeads(t *testing.T) {
	leads := uploadLeads([]string{
		"https://app.example.com/api/upload?token=secret123",
		"https://app.example.com/profile/avatar",
		"https://app.example.com/products?id=3",
		"https://app.example.com/about",
	})
	joined := strings.Join(leads, "\n")
	if !strings.Contains(joined, "app.example.com/api/upload") || !strings.Contains(joined, "avatar") {
		t.Errorf("missing upload leads:\n%s", joined)
	}
	if strings.Contains(joined, "secret123") || strings.Contains(joined, "products") {
		t.Errorf("leak or noise:\n%s", joined)
	}
}

func TestUploadFormAndBodyLeads(t *testing.T) {
	form := uploadFormLeads("post", "https://app.example.com/settings", []string{"avatar(file)", "caption", "ref(hidden)"})
	if len(form) != 1 || !strings.Contains(form[0], "file field avatar") {
		t.Errorf("form leads = %v", form)
	}
	body := "------x\r\nContent-Disposition: form-data; name=\"avatar\"; filename=\"me.png\"\r\nContent-Type: image/png\r\n\r\nPNG"
	leads := uploadBodyLeads("POST", "https://app.example.com/api/upload", body)
	if len(leads) != 1 || strings.Contains(leads[0], "me.png") {
		t.Errorf("body leads = %v", leads)
	}
	if got := uploadBodyLeads("POST", "https://app.example.com/api/login", `{"user":"a"}`); got != nil {
		t.Errorf("quiet body produced %v", got)
	}
}

func TestUploadNoteQuiet(t *testing.T) {
	if note := uploadNote([]string{"https://app.example.com/about"}, nil); note != "" {
		t.Errorf("expected quiet, got %q", note)
	}
	note := uploadNote(nil, []string{"POST app.example.com/settings  file field avatar"})
	if !strings.Contains(note, "File-upload leads") {
		t.Errorf("unexpected note %q", note)
	}
}
