package tools

import (
	"strings"
	"testing"
)

func TestWorkflowLeads(t *testing.T) {
	leads := workflowLeads([]string{
		"https://shop.example.com/checkout/step1",
		"https://shop.example.com/checkout/step2",
		"https://shop.example.com/checkout/step3",
		"https://shop.example.com/checkout/confirm",
		"https://app.example.com/register?step=1",
		"https://app.example.com/register?step=2",
		"https://blog.example.com/post/2026/01",
		"https://blog.example.com/about",
	})
	joined := strings.Join(leads, "\n")
	for _, want := range []string{"checkout/step{n}", "steps seen: 1,2,3", "final-step address", "register?step={n}"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in %q", want, joined)
		}
	}
	if strings.Contains(joined, "blog.example.com") {
		t.Errorf("blog noise in %q", joined)
	}
	if got := workflowLeads([]string{"https://shop.example.com/checkout/step1"}); len(got) != 0 {
		t.Errorf("single step produced %v", got)
	}
	if note := workflowNote(nil); note != "" {
		t.Errorf("expected quiet, got %q", note)
	}
}
