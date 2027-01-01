package term

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"
	"unsafe"
)

// simTerm is a minimal terminal for the full-screen redraws: CUP (\x1b[r;cH), EL 2 (\x1b[2K), ED 0 (\x1b[J),
// pending wrap, SGR and private modes ignored, OSC skipped. A newline that would scroll the screen fails the
// test: the full screen must never scroll (that is what leaked copies into the terminal's scrollback).
func simTerm(t *testing.T, out string, W, H int) []string {
	t.Helper()
	grid := make([][]rune, H)
	r, c := 0, 0
	put := func(ru rune) {
		if c == W { // pending wrap
			r, c = r+1, 0
			if r >= H {
				t.Fatalf("the screen scrolled (wrap past the last row)")
			}
		}
		for len(grid[r]) <= c {
			grid[r] = append(grid[r], ' ')
		}
		grid[r][c] = ru
		c++
	}
	for i := 0; i < len(out); {
		switch {
		case out[i] == '\r':
			c, i = 0, i+1
		case out[i] == '\n':
			if r++; r >= H {
				t.Fatalf("the screen scrolled (newline on the last row)")
			}
			c, i = 0, i+1
		case strings.HasPrefix(out[i:], "\x1b]"): // OSC: to its ST
			j := strings.Index(out[i:], "\x1b\\")
			if j < 0 {
				t.Fatalf("unterminated OSC")
			}
			i += j + 2
		case strings.HasPrefix(out[i:], "\x1b["):
			j := i + 2
			for j < len(out) && (out[j] < 0x40 || out[j] > 0x7e) {
				j++
			}
			params, final := out[i+2:j], out[j]
			i = j + 1
			if strings.HasPrefix(params, "?") {
				continue
			}
			switch final {
			case 'H':
				row, col := 1, 1
				fmt.Sscanf(params, "%d;%d", &row, &col)
				r, c = min(row, H)-1, min(col, W)-1
			case 'K':
				if params == "2" {
					grid[r] = nil
				} else {
					grid[r] = grid[r][:min(c, len(grid[r]))]
				}
			case 'J':
				grid[r] = grid[r][:min(c, len(grid[r]))]
				for k := r + 1; k < H; k++ {
					grid[k] = nil
				}
			}
		default:
			ru, n := utf8.DecodeRuneInString(out[i:])
			put(ru)
			i += n
		}
	}
	rows := make([]string, H)
	for k, g := range grid {
		rows[k] = strings.TrimRight(string(g), " ")
	}
	return rows
}

func sized(buf *bytes.Buffer, w, h int) *Screen {
	s := NewScreen(buf, false)
	s.Width, s.Height = func() int { return w }, func() int { return h }
	return s
}

func lines(prefix string, n int) []string {
	var out []string
	for i := 1; i <= n; i++ {
		out = append(out, fmt.Sprintf("%s%d", prefix, i))
	}
	return out
}

// A short history: the block follows it, like a plain prompt.
func TestShortHistoryBlockFollows(t *testing.T) {
	var buf bytes.Buffer
	s := sized(&buf, 40, 10)
	s.Print("one", "two", "three")
	s.Bottom([]string{"> ", "hint"}, 2)
	g := simTerm(t, buf.String(), 40, 10)
	if g[0] != "one" || g[2] != "three" || g[3] != ">" || g[4] != "hint" || g[5] != "" {
		t.Fatalf("grid:\n%q", g)
	}
	if !strings.HasSuffix(buf.String(), "\x1b[4;3H\x1b[?2026l") { // cursor on the input line, after "> "
		t.Fatalf("cursor: %q", buf.String()[max(0, len(buf.String())-20):])
	}
}

// A tall history: the block sits on the bottom rows, the wheel moves the window, new output while scrolled up
// doesn't move it, and the live tail comes back exactly.
func TestTallHistoryScrollsWithoutMoving(t *testing.T) {
	var buf bytes.Buffer
	s := sized(&buf, 40, 10) // block 2 -> window 8
	s.Print(lines("l", 20)...)
	s.Bottom([]string{"> ", "hint"}, 2)
	home := simTerm(t, buf.String(), 40, 10)
	if home[0] != "l13" || home[7] != "l20" || home[8] != ">" || home[9] != "hint" {
		t.Fatalf("home:\n%q", home)
	}
	s.Scroll(3)
	if g := simTerm(t, buf.String(), 40, 10); g[0] != "l10" || g[7] != "l17" || g[8] != ">" {
		t.Fatalf("up 3:\n%q", g)
	}
	s.Print("new1", "new2") // scrolled up: the view stays put
	if g := simTerm(t, buf.String(), 40, 10); g[0] != "l10" || g[7] != "l17" {
		t.Fatalf("printing moved the scrolled view:\n%q", g)
	}
	s.Scroll(99) // clamps at the top
	if g := simTerm(t, buf.String(), 40, 10); g[0] != "l1" || s.Offset() != 14 {
		t.Fatalf("top (off %d):\n%q", s.Offset(), g)
	}
	s.Follow()
	if g := simTerm(t, buf.String(), 40, 10); g[0] != "l15" || g[7] != "new2" || s.Offset() != 0 {
		t.Fatalf("live tail:\n%q", g)
	}
}

// Wrapped rows and tabs map back to the right rune.
func TestCellsMapToRunes(t *testing.T) {
	var buf bytes.Buffer
	s := sized(&buf, 10, 10)
	s.Print("abcdefghijKLM", "x\tyz")
	g := simTerm(t, buf.String(), 10, 10)
	if g[0] != "abcdefghij" || g[1] != "KLM" || g[2] != "x       yz" {
		t.Fatalf("grid:\n%q", g)
	}
	for _, c := range []struct{ x, y, line, col int }{{1, 1, 0, 0}, {10, 1, 0, 9}, {1, 2, 0, 10}, {3, 2, 0, 12}, {7, 2, 0, 13},
		{1, 3, 1, 0}, {4, 3, 1, 1}, {9, 3, 1, 2}, {10, 3, 1, 3}} {
		if p, ok := s.At(c.x, c.y); !ok || p != (Pos{c.line, c.col}) {
			t.Errorf("At(%d,%d) = %v %v, want {%d %d}", c.x, c.y, p, ok, c.line, c.col)
		}
	}
	if _, ok := s.At(1, 4); ok {
		t.Error("a row under the history maps to a line")
	}
}

// A drag highlights characters, not whole lines; the copy is exactly what was highlighted.
func TestSelectionIsCharacters(t *testing.T) {
	var buf bytes.Buffer
	s := sized(&buf, 40, 10)
	s.color = true
	s.Print("hello world", "\x1b[36mcyan text\x1b[0m", "tail")
	s.Select(Pos{1, 3}, Pos{0, 6}) // either order
	if !strings.Contains(buf.String(), "\x1b[7mworld") || !strings.Contains(buf.String(), "\x1b[36m\x1b[7mcyan\x1b[27m text") {
		t.Fatalf("highlight:\n%q", buf.String())
	}
	if lo, hi, ok := s.Selection(); !ok || lo != (Pos{0, 6}) || hi != (Pos{1, 4}) {
		t.Fatalf("selection %v %v %v", lo, hi, ok)
	}
	t.Setenv("PATH", t.TempDir()) // no clipboard tool: the real clipboard is not touched
	if r := s.Yank(); r.Text != "world\ncyan" {
		t.Fatalf("yank: %+v", r)
	}
	s.Select(Pos{2, 1}, Pos{2, 1}) // a click without a drag: nothing selected
	if _, _, ok := s.Selection(); ok {
		t.Fatal("a click selected something")
	}
	s.Select(Pos{2, 0}, Pos{2, max(0, len(plain(s.hist[2]))-1)})
	if r := s.Yank(); r.Text != "tail" {
		t.Fatalf("line yank: %+v", r)
	}
}

// The input line and the status line can be highlighted too, on their own or with the history above, while they change.
func TestSelectionHoldsTheBlock(t *testing.T) {
	var buf bytes.Buffer
	s := sized(&buf, 40, 10)
	t.Setenv("PATH", t.TempDir())
	s.Print("one", "two")
	s.Bottom([]string{"> hi", "YOLO · model"}, 0)
	from, _ := s.At(2, 2)
	to, ok := s.At(4, 4)
	if !ok || s.Rows() != 4 {
		t.Fatal("the status line can't be reached", to, s.Rows())
	}
	s.Select(from, to)
	if !strings.Contains(buf.String(), "\x1b[7mYOLO\x1b[27m · model") {
		t.Errorf("highlight: %q", buf.String())
	}
	s.Print("three")
	s.Bottom([]string{"working", "> hi", "YOLO · model"}, 0) // the block grew, and the line stays the same one
	if r := s.Yank(); r.Text != "wo\nthree\nworking\n> hi\nYOLO" {
		t.Errorf("copied %q", r.Text)
	}
	s.Select(to, Pos{to.Line, to.Col - 3})
	if r := s.Yank(); r.Text != "YOLO" {
		t.Errorf("copied %q", r.Text)
	}
	s.Bottom([]string{"> hi", "copied 4 characters"}, 0)
	if r := s.Yank(); r.Text != "YOLO" {
		t.Errorf("the note about the copy was copied: %q", r.Text)
	}
	if _, ok := s.At(1, 8); ok {
		t.Error("an empty row holds nothing")
	}
}

// Expanding a view keeps the clicked line on its row; collapsing brings the window back.
func TestSpliceKeepsTheClickedRow(t *testing.T) {
	var buf bytes.Buffer
	s := sized(&buf, 40, 12) // block 2 -> window 10
	s.Print(lines("a", 6)...)
	hdr := s.Print("header", "x1", "more")
	s.Print(lines("b", 4)...)
	s.Bottom([]string{"> ", "hint"}, 2)
	rowOf := func(line int) int {
		for y := 1; y <= s.ContentRows(); y++ {
			if p, ok := s.At(1, y); ok && p.Line == line {
				return y
			}
		}
		return -1
	}
	before := rowOf(hdr)
	n := s.Splice(hdr, 3, append([]string{"header"}, lines("x", 12)...))
	if n != 13 || rowOf(hdr) != before {
		t.Fatalf("expanded: span %d, header row %d want %d", n, rowOf(hdr), before)
	}
	s.Splice(hdr, n, []string{"header", "x1", "more"})
	if rowOf(hdr) != before || s.Offset() != 0 {
		t.Fatalf("collapsed: header row %d want %d, off %d", rowOf(hdr), before, s.Offset())
	}
	g := simTerm(t, buf.String(), 40, 12)
	if g[0] != "a4" || g[9] != "b4" || g[10] != ">" {
		t.Fatalf("collapsed grid:\n%q", g)
	}
}

// The spinner redraws only the block; the full screen opens and closes, and the history is printed on close.
func TestBlockRedrawAndClose(t *testing.T) {
	var buf bytes.Buffer
	s := sized(&buf, 40, 10)
	s.Open()
	s.Print("hello")
	s.Bottom([]string{"spin 1"}, 0)
	buf.Reset()
	s.Bottom([]string{"spin 2"}, 0)
	if strings.Contains(buf.String(), "hello") || !strings.Contains(buf.String(), "spin 2") {
		t.Fatalf("block redraw: %q", buf.String())
	}
	buf.Reset()
	s.Close()
	if got := buf.String(); got != "\x1b[?1049lhello\x1b[0m\n" {
		t.Fatalf("close: %q", got)
	}
}

func TestCopySystemUsesFirstToolOnPath(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "got.txt")
	// a fake wl-copy: stdin -> file
	if err := os.WriteFile(filepath.Join(dir, "wl-copy"),
		[]byte("#!/bin/sh\ncat > "+out+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	var buf bytes.Buffer
	s := NewScreen(&buf, false)
	s.Print("alpha", "beta")
	s.Select(Pos{0, 0}, Pos{1, 3})
	if r := s.Yank(); r.Text != "alpha\nbeta" || r.Sys != "wl-copy" || !r.OSC {
		t.Fatalf("yank: %+v", r)
	}
	b, err := os.ReadFile(out)
	if err != nil || string(b) != "alpha\nbeta" {
		t.Fatalf("wl-copy got %q err %v", b, err)
	}
	if !strings.Contains(buf.String(), "\x1b]52;c;") { // OSC 52 still went out too
		t.Fatal("OSC 52 missing from Yank")
	}
}

func TestStyleCleansAndColors(t *testing.T) {
	if got := NewScreen(nil, false).Style(Red, "x\x1b[2Jy"); got != "x?[2Jy" {
		t.Fatalf("no color: %q", got)
	}
	got := NewScreen(nil, true).Style(Green, "ok\x1b]52;c;x\x07")
	if !strings.HasPrefix(got, "\x1b[32m") || !strings.HasSuffix(got, "\x1b[0m") || strings.Contains(got, "\x1b]") {
		t.Fatalf("color: %q", got)
	}
}

// openPTY returns a pseudo-terminal's controlling and terminal sides, so raw mode is tested on a real tty.
func openPTY(t *testing.T) (*os.File, *os.File) {
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Skip("no /dev/ptmx")
	}
	var n, unlock uint32
	syscall.Syscall(syscall.SYS_IOCTL, m.Fd(), syscall.TIOCSPTLCK, uintptr(unsafe.Pointer(&unlock)))
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, m.Fd(), syscall.TIOCGPTN, uintptr(unsafe.Pointer(&n))); e != 0 {
		t.Skip("TIOCGPTN failed")
	}
	s, err := os.OpenFile("/dev/pts/"+itoa(int(n)), os.O_RDWR, 0)
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { s.Close(); m.Close() })
	return m, s
}

func itoa(n int) string {
	if n < 10 {
		return string(rune('0' + n))
	}
	return itoa(n/10) + string(rune('0'+n%10))
}

func TestRawModeAndRestore(t *testing.T) {
	_, s := openPTY(t)
	fd := int(s.Fd())
	if !IsTerminal(fd) {
		t.Fatal("pty not seen as a terminal")
	}
	f, _ := os.CreateTemp(t.TempDir(), "x")
	if IsTerminal(int(f.Fd())) {
		t.Fatal("a file is not a terminal")
	}
	before := termios(t, fd)
	restore, err := MakeRaw(fd)
	if err != nil {
		t.Fatal(err)
	}
	raw := termios(t, fd)
	if raw.Lflag&(syscall.ICANON|syscall.ECHO|syscall.ISIG) != 0 || raw.Oflag&syscall.OPOST == 0 {
		t.Fatalf("raw lflag %x oflag %x", raw.Lflag, raw.Oflag)
	}
	restore()
	if after := termios(t, fd); after != before {
		t.Fatal("restore did not bring the old mode back")
	}
	if w := Width(fd); w <= 0 {
		t.Fatalf("width %d", w)
	}
}

func termios(t *testing.T, fd int) syscall.Termios {
	var tio syscall.Termios
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), syscall.TCGETS, uintptr(unsafe.Pointer(&tio))); e != 0 {
		t.Fatal(e)
	}
	return tio
}

// Find matches any case, rune columns; Reveal brings a line far up into view and leaves a visible one alone.
func TestFindAndReveal(t *testing.T) {
	var buf bytes.Buffer
	s := sized(&buf, 40, 10) // block 2 -> window 8
	s.Print(append([]string{"Token: \x1b[33mABC\x1b[0m and token"}, lines("l", 30)...)...)
	s.Bottom([]string{"> ", "hint"}, 2)
	if got := s.Find("TOKEN"); len(got) != 2 || got[0] != (Pos{0, 0}) || got[1] != (Pos{0, 15}) {
		t.Fatalf("find: %v", got)
	}
	if got := s.Find("abc"); len(got) != 1 || got[0] != (Pos{0, 7}) {
		t.Fatalf("find through colors: %v", got)
	}
	s.Reveal(28) // on screen already: no move
	if s.Offset() != 0 {
		t.Fatalf("revealing a visible line scrolled: %d", s.Offset())
	}
	s.Reveal(0)
	if p, ok := s.At(1, 1); !ok || p.Line != 0 {
		t.Fatalf("line 0 not at the top after Reveal: %v %v (off %d)", p, ok, s.Offset())
	}
	s.Reveal(15)
	if g := simTerm(t, buf.String(), 40, 10); g[2] != "l15" {
		t.Fatalf("line 15 should sit a third down:\n%q", g)
	}
}

// Open asks for the background; Light then writes every color in the light palette, lines printed before too.
func TestLightPalette(t *testing.T) {
	var buf bytes.Buffer
	s := sized(&buf, 40, 10)
	s.color = true
	s.Open()
	if !strings.Contains(buf.String(), "\x1b]11;?\x1b\\") {
		t.Fatal("Open didn't ask for the background")
	}
	s.Print(s.Style(Yellow, "str") + s.Style(Red, "err"))
	buf.Reset()
	s.Light()
	s.Close()
	if out := buf.String(); strings.Contains(out, "\x1b[33m") || strings.Count(out, "\x1b[38;5;130mstr") != 2 || strings.Count(out, "\x1b[31merr") != 2 {
		t.Fatalf("redraw and transcript should be light, red kept: %q", out)
	}
}

// With Full wider than Width, the side panel shows right of the history on every row; clicks there aren't the
// history's. Full no wider: no panel.
func TestSidePanel(t *testing.T) {
	var buf bytes.Buffer
	s := sized(&buf, 40, 6)
	full := 60
	s.Full = func() int { return full }
	s.SetSide([]string{"Tasks 1/2", "☐ exploit"})
	s.Print(strings.Repeat("x", 45))
	s.Bottom([]string{"> "}, 2)
	g := simTerm(t, buf.String(), 60, 6)
	for r, want := range []string{"│ Tasks 1/2", "│ ☐ exploit", "│", "│", "│", "│"} {
		if got := strings.TrimRight(string([]rune(g[r])[min(41, len([]rune(g[r]))):]), " "); got != want {
			t.Errorf("row %d: %q, want %q (%q)", r+1, got, want, g[r])
		}
	}
	if []rune(g[0])[39] != 'x' || []rune(g[0])[40] != ' ' || !strings.HasPrefix(g[1], "xxxxx ") {
		t.Errorf("the history should wrap at 40: %q / %q", g[0], g[1])
	}
	p, ok := s.At(43, 1)
	if q, _ := s.At(44, 2); !ok || Together(p, Pos{0, 0}) || !Together(p, q) {
		t.Error("a click on the panel hit the history")
	} else if s.Select(p, q); !strings.Contains(buf.String(), "\x1b[7mTasks 1/2") {
		t.Error("the panel's text isn't highlighted")
	}
	t.Setenv("PATH", t.TempDir())
	if r := s.Yank(); r.Text != "Tasks 1/2\n☐" {
		t.Errorf("copied from the panel: %q", r.Text)
	}
	s.ClearSelection()
	buf.Reset()
	full = 40
	s.Print("y")
	if strings.Contains(buf.String(), "│") {
		t.Error("no room: the panel should be gone")
	}
}

// A click on a link finds the whole URL, even wrapped over rows or followed by punctuation.
func TestLinkAt(t *testing.T) {
	var buf bytes.Buffer
	s := sized(&buf, 20, 10)
	s.Print("see https://app.example.test/family.php?id=36, then (https://x.test/a_(b)) end")
	s.Bottom([]string{"> "}, 2)
	if got := s.LinkAt(5, 1); got != "https://app.example.test/family.php?id=36" {
		t.Errorf("first row: %q", got)
	}
	if got := s.LinkAt(3, 3); got != "https://app.example.test/family.php?id=36" { // wrapped part
		t.Errorf("wrapped row: %q", got)
	}
	if got := s.LinkAt(1, 1); got != "" {
		t.Errorf("off the link: %q", got)
	}
	// second link, on its own line so the cell is easy to name
	s2 := sized(&buf, 40, 10)
	s2.Print("go (https://x.test/a_(b)) now")
	s2.Bottom([]string{"> "}, 2)
	if got := s2.LinkAt(6, 1); got != "https://x.test/a_(b)" {
		t.Errorf("parenthesized: %q", got)
	}
}

func TestTitleNamesTheTabOnceAndCannotSendEscapes(t *testing.T) {
	var b bytes.Buffer
	s := NewScreen(&b, true)
	s.Title("● find\nthe \x1b]52;c;AAAA\x07 bug")
	s.Title("● find\nthe \x1b]52;c;AAAA\x07 bug")
	if got, want := b.String(), "\x1b]0;● find the ?]52;c;AAAA? bug\x1b\\"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	b.Reset()
	NewScreen(&b, false).Title("x") // no terminal: nothing is written
	if b.Len() != 0 {
		t.Errorf("got %q", b.String())
	}
}

func TestAttentionCallsOnlyAUserWhoLeft(t *testing.T) {
	t.Setenv("PATH", "") // no tool for the desktop: the terminal's own notification
	var b bytes.Buffer
	s := NewScreen(&b, true)
	s.Attention("is done") // the terminal never said where the user looks
	s.Focus(true)
	s.Attention("is done")
	if b.Len() != 0 {
		t.Fatalf("called a user who is here: %q", b.String())
	}
	s.Focus(false)
	s.Attention("is done: find\x1b]0;x\x07 it")
	if got, want := b.String(), "\a\x1b]9;osm: is done: find?]0;x? it\x1b\\"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	b.Reset()
	plain := NewScreen(&b, false)
	plain.Focus(false)
	plain.Attention("x")
	if b.Len() != 0 {
		t.Errorf("no terminal, and yet %q", b.String())
	}
	var d Decoder
	if ks := d.Feed([]byte("a\x1b[O\x1b[Ib")); len(ks) != 4 || ks[1].Code != FocusOut || ks[2].Code != FocusIn {
		t.Errorf("keys: %+v", ks)
	}
}

// A lent keyboard leaves what is typed to the other program, and reads again once it is back.
func TestALentKeyboardTakesNoInput(t *testing.T) {
	var p [2]int
	if err := syscall.Pipe(p[:]); err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(p[0])
	k, err := NewKeyboard(p[0])
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan string)
	go func() {
		defer close(got)
		for buf := make([]byte, 16); ; {
			n, err := k.Read(buf)
			if err != nil {
				return
			}
			got <- string(buf[:n])
		}
	}()
	syscall.Write(p[1], []byte("a"))
	if s := <-got; s != "a" {
		t.Fatalf("read %q", s)
	}
	back := k.Lend()
	syscall.Write(p[1], []byte("b"))
	select {
	case s := <-got:
		t.Fatalf("read %q while lent", s)
	case <-time.After(100 * time.Millisecond):
	}
	other := make([]byte, 4)
	if n, _ := syscall.Read(p[0], other); string(other[:n]) != "b" {
		t.Fatalf("the other program got %q", other[:n])
	}
	back()
	syscall.Write(p[1], []byte("c"))
	if s := <-got; s != "c" {
		t.Fatalf("read %q after it came back", s)
	}
	syscall.Close(p[1])
	if s, open := <-got; open {
		t.Fatalf("read %q at the end of input", s)
	}
}

func TestLineMovesByWordCutsPutsBackAndUndoes(t *testing.T) {
	var d Decoder
	var l Line
	typed := func(s string) string {
		for _, k := range d.Feed([]byte(s)) {
			l.Handle(k)
		}
		return l.Text()
	}
	typed("scan the api host")
	if got := typed("\x1b[1;5D\x1b[1;3D\x1bbX"); got != "scan Xthe api host" { // Ctrl+Left, Alt+Left, Alt+B
		t.Errorf("three words back: %q", got)
	}
	if got := typed("\x1b[1;5C\x1bf\x17"); got != "scan Xthe  host" { // two words on, then Ctrl+W cuts the one before
		t.Errorf("cut a word: %q", got)
	}
	if got := typed("\x0b"); got != "scan Xthe " || typed("\x01\x19") != " hostscan Xthe " { // Ctrl+K to the end, Ctrl+Y at the start
		t.Errorf("cut to the end and put back: %q, %q", got, l.Text())
	}
	if got := typed("\x1f\x1f"); got != "scan Xthe  host" { // Ctrl+_ twice: before the put back and before the cut
		t.Errorf("undo: %q", got)
	}
	l.Set("one\ntwo")
	if got := typed("\x01\x0b\x0b"); got != "two" { // Ctrl+K takes a line, then the break
		t.Errorf("lines: %q", got)
	}
	if got := typed("\x15\x1f"); got != "two" { // Ctrl+U, undone
		t.Errorf("clear and undo: %q", got)
	}
	for range 300 {
		typed("x\x7f")
	}
	if len(l.undo) > 100 {
		t.Errorf("%d states kept", len(l.undo))
	}
	secret := Line{Mask: true}
	secret.Set("key")
	secret.Handle(Key{Code: CtrlU})
	if secret.Handle(Key{Code: CtrlY}); secret.Text() != "" {
		t.Error("a masked line put its text back")
	}
}
