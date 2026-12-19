package term

import "testing"

func typeIn(l *Line, s string) {
	for _, r := range s {
		l.Handle(Key{Code: Rune, Rune: r})
	}
}

func TestLineEditing(t *testing.T) {
	l := &Line{Prompt: "> "}
	typeIn(l, "helo")
	l.Handle(Key{Code: Left})
	typeIn(l, "l")
	if l.Text() != "hello" {
		t.Fatalf("insert: %q", l.Text())
	}
	l.Handle(Key{Code: CtrlA})
	l.Handle(Key{Code: Delete})
	if l.Text() != "ello" {
		t.Fatalf("delete: %q", l.Text())
	}
	l.Handle(Key{Code: CtrlE})
	l.Handle(Key{Code: CtrlW})
	if l.Text() != "" {
		t.Fatalf("ctrl-w: %q", l.Text())
	}
	l.Handle(Key{Code: Paste, Text: "a\nb"})
	if v, _ := l.View(80); v != "> a↵b" || l.Text() != "a\nb" {
		t.Fatalf("paste view %q text %q", v, l.Text())
	}
	if !l.Handle(Key{Code: Enter}) {
		t.Fatal("enter must submit")
	}
	l.Set("")
	l.Handle(Key{Code: Up})
	if l.Text() != "a\nb" {
		t.Fatalf("history: %q", l.Text())
	}
	l.Handle(Key{Code: Down})
	if l.Text() != "" {
		t.Fatalf("history down: %q", l.Text())
	}
	m := &Line{Mask: true}
	typeIn(m, "abc")
	if v, _ := m.View(80); v != "•••" {
		t.Fatalf("mask: %q", v)
	}
	m.Handle(Key{Code: Enter})
	if len(m.History) != 0 {
		t.Fatal("a masked line must not enter the history")
	}
}

func TestLineViewScrolls(t *testing.T) {
	l := &Line{Prompt: "> "}
	for i := 0; i < 100; i++ {
		typeIn(l, "x")
	}
	v, cur := l.View(20)
	if n := len([]rune(v)); n > 19 || cur >= 19 || cur < 0 {
		t.Fatalf("view %d runes, cursor %d", n, cur)
	}
}
