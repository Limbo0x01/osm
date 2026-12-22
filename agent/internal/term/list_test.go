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

func TestMenu(t *testing.T) {
	l := &List{Title: "Select model", Items: []Item{
		{Group: "a", Label: "(none)", Off: true}, {Group: "b", Label: "one", Detail: "x"}, {Group: "b", Label: "longer", Detail: "y", Now: true}, {Group: "c", Label: "three", Value: "3"}}}
	show := func() string {
		return strings.Join(l.Menu(80, 10, func(st Style, s string) string {
			if st == Cyan {
				return "<" + s + ">"
			}
			return s
		}), "\n")
	}
	l.Start()
	if s := show(); !strings.Contains(s, "<  ❯ 2.  longer ✔  y>") || !strings.Contains(s, "    1.  one       ") || strings.Count(s, "<") != 1 {
		t.Fatalf("the model in use isn't highlighted:\n%s", s)
	}
	l.Handle(Key{Code: Up})
	l.Handle(Key{Code: Up}) // over it is only one that can't be picked
	if s := show(); !strings.Contains(s, "<  ❯ 1.  one") {
		t.Fatalf("up:\n%s", s)
	}
	if done, pick := l.Handle(Key{Code: Rune, Rune: '3'}); !done || pick == nil || pick.Value != "3" {
		t.Fatalf("3 picked %+v", pick)
	}
	l.Handle(Key{Code: Rune, Rune: 'o'})
	if done, _ := l.Handle(Key{Code: Rune, Rune: '3'}); done || !strings.Contains(show(), "no match") {
		t.Fatalf("a digit after a letter is part of the filter:\n%s", show())
	}
	many := &List{}
	for i := 0; i < 40; i++ {
		many.Items = append(many.Items, Item{Label: "m", Now: i == 30})
	}
	many.Start()
	if s := strings.Join(many.Menu(80, 5, func(_ Style, s string) string { return s }), "\n"); !strings.Contains(s, "❯ 31.") || !strings.Contains(s, "40 in all") || strings.Count(s, ". m") != 5 {
		t.Fatalf("a long list:\n%s", s)
	}
}
