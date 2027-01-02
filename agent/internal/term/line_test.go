package term

import (
	"slices"
	"strings"
	"testing"
)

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

func TestNewlineKeys(t *testing.T) {
	var l Line
	for _, k := range []Key{{Code: Rune, Rune: 'a'}, {Code: Newline}, {Code: Rune, Rune: 'b'}, {Code: Rune, Rune: '\\'}} {
		l.Handle(k)
	}
	if l.Handle(Key{Code: Enter}) {
		t.Fatal("Enter after a trailing backslash must not submit")
	}
	l.Handle(Key{Code: Rune, Rune: 'c'})
	if !l.Handle(Key{Code: Enter}) || l.Text() != "a\nb\nc" {
		t.Fatalf("%q", l.Text())
	}
}

// A long text goes on in new rows, broken at spaces; the cursor is where the text says.
func TestRowsWrap(t *testing.T) {
	for _, c := range []struct {
		text     string
		pos      int // -1 = the end
		want     []string
		row, col int
	}{
		{"short", -1, []string{"> short"}, 0, 7},
		{"", -1, []string{"> "}, 0, 2},
		{"find the bugs in here", -1, []string{"> find the ", "  bugs in ", "  here"}, 2, 6}, // 9 columns of text
		{"find the bugs in here", 9, []string{"> find the ", "  bugs in ", "  here"}, 1, 2},
		{"abcdefghijklmnopqrst", -1, []string{"> abcdefghi", "  jklmnopqr", "  st"}, 2, 4}, // no space to break at
		{"abcdefghi", -1, []string{"> abcdefghi"}, 0, 11},
		{"one\ntwo\n", -1, []string{"> one", "  two", "  "}, 2, 2},
		{"one\ntwo", 3, []string{"> one", "  two"}, 0, 5},
		{"中文中文中文", -1, []string{"> 中文中文", "  中文"}, 1, 6},
		{"a\x1b[2Jb", 2, []string{"> a·[2Jb"}, 0, 4},
	} {
		l := Line{Prompt: "> "}
		l.Set(c.text)
		if c.pos >= 0 {
			l.pos = c.pos
		}
		rows, row, col := l.Rows(12)
		if !slices.Equal(rows, c.want) || row != c.row || col != c.col {
			t.Errorf("%q at %d: %q cursor %d,%d, want %q %d,%d", c.text, c.pos, rows, row, col, c.want, c.row, c.col)
		}
	}
	l := Line{Prompt: "> "}
	l.Set(strings.Repeat("line\n", 50) + "end")
	if rows, row, _ := l.Rows(40); len(rows) != maxRows || rows[row] != "  end" {
		t.Errorf("a long paste, cursor at its end: %d rows, on %q", len(rows), rows[row])
	}
	l.pos = 0
	if rows, row, _ := l.Rows(40); len(rows) != maxRows || row != 0 || rows[0] != "> line" {
		t.Errorf("and at its start: %q", rows)
	}
	l.Mask = true
	if rows, _, _ := l.Rows(40); strings.Contains(strings.Join(rows, ""), "line") {
		t.Error("a masked text is shown")
	}
}

// Inserting lines above and below the visible input must not move the cursor
// or make each redraw allocate for those offscreen lines.
func TestRowsLongPaste(t *testing.T) {
	view := func(n int) float64 {
		l := Line{Prompt: "> "}
		top := strings.Repeat("above\n", n)
		l.Set(top + "中文\tX\n" + strings.Repeat("below\n", n))
		l.pos = len(top) + 2
		rows, row, col := l.Rows(80)
		want := []string{"  above", "  above", "  above", "  above", "  above",
			"  中文 X", "  below", "  below", "  below", "  below"}
		if !slices.Equal(rows, want) || row != 5 || col != 6 {
			t.Fatalf("%d lines either side: got %q at %d,%d", n, rows, row, col)
		}
		return testing.AllocsPerRun(5, func() { l.Rows(80) })
	}
	if short, long := view(20), view(2000); long > 2*short {
		t.Errorf("redraw allocations grew from %.0f to %.0f for the same visible rows", short, long)
	}
}

func BenchmarkRowsPaste(b *testing.B) {
	line := "build step 17: compiled a module successfully and saved results\n"
	for _, tc := range []struct {
		name string
		text string
	}{
		{"short", "hello"},
		{"16KiB", strings.Repeat(line, 256)},
		{"256KiB", strings.Repeat(line, 4096)},
	} {
		b.Run(tc.name, func(b *testing.B) {
			l := Line{Prompt: "> "}
			l.Set(tc.text)
			b.ReportAllocs()
			for b.Loop() {
				l.Rows(80)
			}
		})
	}
}
