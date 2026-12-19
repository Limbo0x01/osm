package term

import (
	"strings"
	"testing"
)

func TestListFilterAndPick(t *testing.T) {
	l := &List{Title: "Select model", Items: []Item{
		{Group: "qwen4", Label: "qwen4-35b", Value: "qwen4/qwen4-35b"},
		{Group: "local", Label: "turbo", Value: "local/turbo", Off: true},
		{Group: "openai", Label: "gpt-x", Value: "openai/gpt-x"},
	}}
	for _, r := range "gp" {
		l.Handle(Key{Code: Rune, Rune: r})
	}
	lines := l.Lines(80, 10)
	joined := ""
	for _, s := range lines {
		joined += s + "\n"
	}
	if !strings.Contains(joined, "› gpt-x") || strings.Contains(joined, "qwen4-35b") || strings.Contains(joined, "turbo") {
		t.Fatalf("filtered view:\n%s", joined)
	}
	if done, pick := l.Handle(Key{Code: Enter}); !done || pick == nil || pick.Value != "openai/gpt-x" {
		t.Fatalf("pick %v %+v", done, pick)
	}
	l.Filter.Set("turbo")
	if done, pick := l.Handle(Key{Code: Enter}); done || pick != nil {
		t.Fatal("an offline item can't be picked")
	}
	if done, pick := l.Handle(Key{Code: Esc}); !done || pick != nil {
		t.Fatal("esc closes without a pick")
	}
}

func TestListLinesFitWidth(t *testing.T) {
	l := &List{Title: "t", Items: []Item{{Group: "g", Label: "a-very-long-model-name-that-does-not-fit", Detail: "and a detail"}}}
	for _, s := range l.Lines(20, 10) {
		if n := len([]rune(s)); n > 19 {
			t.Fatalf("line %q is %d runes", s, n)
		}
	}
}
