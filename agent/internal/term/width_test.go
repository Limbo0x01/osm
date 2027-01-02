package term

import "testing"

func TestRuneWidth(t *testing.T) {
	for r, w := range map[rune]int{'a': 1, '中': 2, '🚩': 2, '👋': 2, '\u0301': 0, '\u200d': 0, '\ufe0f': 0, '→': 1} {
		if got := RuneWidth(r); got != w {
			t.Errorf("%q: %d, want %d", r, got, w)
		}
	}
	if Cut("中文字", 5) != "中…" || Cut("abc", 5) != "abc" || StrWidth("a🚩") != 3 {
		t.Fatalf("Cut/StrWidth: %q %q %d", Cut("中文字", 5), Cut("abc", 5), StrWidth("a🚩"))
	}
}

func TestLineViewCountsWideRunes(t *testing.T) {
	l := Line{Prompt: "> "}
	l.Set("中文")
	if v, cur := l.View(6); v != "中文" || cur != 4 {
		t.Fatalf("view %q cursor %d", v, cur)
	}
	if v, cur := l.View(20); v != "> 中文" || cur != 6 {
		t.Fatalf("view %q cursor %d", v, cur)
	}
}

func TestWrapCountsWideRunes(t *testing.T) {
	s := NewScreen(nil, false)
	for _, l := range s.Markdown("🚩🚩🚩🚩🚩🚩 flag", 10) {
		if StrWidth(l) > 10 {
			t.Fatalf("%q is %d columns", l, StrWidth(l))
		}
	}
}

func TestWideEmoji(t *testing.T) {
	for _, r := range "✅❌⭐⚡⌚⏳" {
		if got := RuneWidth(r); got != 2 {
			t.Errorf("%q: width %d, want 2", r, got)
		}
	}
	if got := Cut("✅❌", 4); got != "✅…" {
		t.Errorf("Cut: got %q, want %q", got, "✅…")
	}
}
