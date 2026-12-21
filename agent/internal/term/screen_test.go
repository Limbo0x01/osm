package term

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"unicode/utf8"
	"unsafe"
)

// simTerm is a minimal terminal: 24 rows (Height(1) fallback), 80 cols, \r \n \x1b[J
// \x1b[nA \x1b[nC, SGR ignored, pending-wrap like a real terminal (wrap on next printable,
// \n cancels). It catches the replay duplication bugs: replays must land on the window's
// top in display rows, or every Print while scrolled leaves a permanent copy of the
// first (wrapped) line behind.
func simTerm(t *testing.T, out string) []string {
	t.Helper()
	const W, H = 80, 24
	grid := make([]string, H)
	r, c := 0, 0
	flush := func() {
		for r >= H {
			r--
			grid = append(grid[1:], "")
		}
	}
	for i := 0; i < len(out); {
		switch {
		case out[i] == '\r':
			c = 0
			i++
		case out[i] == '\n':
			r++ // \n cancels a pending wrap: no extra blank row
			flush()
			c = 0
			i++
		case out[i] == 0x1b && i+1 < len(out) && out[i+1] == '[':
			j := i + 2
			for j < len(out) && (out[j] < 0x40 || out[j] > 0x7e) {
				j++
			}
			if j >= len(out) {
				t.Fatalf("dangling CSI in %q", out)
			}
			params, final := out[i+2:j], out[j]
			n := 0
			fmt.Sscanf(params, "%d", &n)
			switch final {
			case 'J': // clear cursor to end of screen
				if n == 0 {
					grid[r] = grid[r][:max(0, min(c, len(grid[r])))]
					for k := r + 1; k < len(grid); k++ {
						grid[k] = ""
					}
				}
			case 'A':
				r = max(0, r-n)
			case 'C':
				c += n
			}
			i = j + 1
		case out[i] == 0x1b:
			i++ // lone ESC: nothing to do
		default:
			ru, n := utf8.DecodeRuneInString(out[i:])
			if c == W { // pending wrap: next printable starts the next row
				r++
				flush()
				c = 0
			}
			if r < len(grid) {
				row := []rune(grid[r])
				for len(row) <= c {
					row = append(row, ' ')
				}
				row[c] = ru
				grid[r] = string(row)
				c++
			}
			i += n
		}
	}
	return grid
}

func firstRow(s string) string { return string([]rune(s)[:80]) }

func TestReplayWhileScrolledNoDuplicates(t *testing.T) {
	const banner = "OSM v0.2.15 · local/muse-glimmer-1.5 · scratch folder (cd into a challenge to work there) · /help for commands"
	var buf bytes.Buffer
	s := NewScreen(&buf, false)
	s.Print(banner)            // hist 1, wraps to 2 display rows at 80 cols
	s.Bottom([]string{"> ", "hint"}, 2)
	s.Scroll(9) // off clamps to total rows (2), topRow stays 0
	s.Print("cmd")             // replay while scrolled
	s.Print("1", "2", "3")     // more lines while scrolled
	s.Print("hint-line")
	grid := simTerm(t, buf.String()) // short history: all lines, block pinned at the bottom
	if grid[0] != firstRow(banner) || grid[2] != "cmd" || grid[7] != "> " {
		t.Fatalf("scrolled grid:\n%q", grid[:9])
	}
	s.Scroll(-99) // back to live tail
	seen := map[string]int{}
	for _, row := range grid {
		if row != "" {
			seen[row]++
		}
	}
	for _, want := range []string{"cmd", "1", "2", "3", "hint-line", "> ", "hint"} {
		if seen[want] != 1 {
			t.Fatalf("final screen: %q x%d (want 1):\n%q", want, seen[want], grid)
		}
	}
	if n := seen[firstRow(banner)]; n != 1 { // banner first row, once
		t.Fatalf("banner first row x%d (want 1):\n%q", n, grid)
	}
	if len(seen) != 9 { // 8 lines + banner's wrapped second row
		t.Fatalf("final screen rows: %v", seen)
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
	s.SetSelection(0, 1)
	if r := s.Yank(); r.Text != "alpha\nbeta\n" || r.Sys != "wl-copy" || !r.OSC {
		t.Fatalf("yank: %+v", r)
	}
	b, err := os.ReadFile(out)
	if err != nil || string(b) != "alpha\nbeta\n" {
		t.Fatalf("wl-copy got %q err %v", b, err)
	}
	if !strings.Contains(buf.String(), "\x1b]52;c;") { // OSC 52 still went out too
		t.Fatal("OSC 52 missing from Yank")
	}
}

func TestScrollReplaysHistory(t *testing.T) {
	var buf bytes.Buffer
	s := NewScreen(&buf, true)
	s.Print("l1", "l2", "l3", "l4")
	s.Bottom([]string{"> "}, 2)
	if s.HistLen() != 4 || s.Offset() != 0 {
		t.Fatalf("hist %d off %d", s.HistLen(), s.Offset())
	}
	s.Scroll(2)
	if s.Offset() != 2 {
		t.Fatalf("off after up: %d", s.Offset())
	}
	if !strings.Contains(buf.String(), "\x1b[23A\r\x1b[Jl1\nl2\nl3\nl4\n>") { // short history: all lines, block below
		t.Fatalf("replay up:\n%q", buf.String())
	}
	s.Scroll(-99) // clamp at the live tail
	if s.Offset() != 0 {
		t.Fatalf("off after down: %d", s.Offset())
	}
	s.Scroll(99) // clamp at the top of history (4 display rows)
	if s.Offset() != 4 {
		t.Fatalf("off at top: %d", s.Offset())
	}
}

// The window slides over a tall history: up moves the top, down restores it exactly.
func TestWindowSlidesAndRestores(t *testing.T) {
	var buf bytes.Buffer
	s := NewScreen(&buf, false) // Height(1) fallback 24, block 2 -> win 22
	s.Print("l1", "l2", "l3", "l4", "l5", "l6", "l7", "l8", "l9", "l10", "l11", "l12",
		"l13", "l14", "l15", "l16", "l17", "l18", "l19", "l20", "l21", "l22", "l23", "l24", "l25", "l26", "l27", "l28", "l29", "l30")
	s.Bottom([]string{"> ", "hint"}, 2)
	home := simTerm(t, buf.String())
	if home[0] != "l9" || home[21] != "l30" || home[22] != "> " { // last 22 rows, block at win+1
		t.Fatalf("home:\n%q", home[:24])
	}
	s.Scroll(3)
	up := simTerm(t, buf.String())
	if up[0] != "l6" || up[21] != "l27" || up[22] != "> " { // window moved up 3, block pinned
		t.Fatalf("up 3:\n%q", up[:24])
	}
	s.Scroll(3)
	up6 := simTerm(t, buf.String())
	if up6[0] != "l3" || up6[21] != "l24" {
		t.Fatalf("up 6:\n%q", up6[:24])
	}
	s.Scroll(-6) // back down: identical to home
	down := simTerm(t, buf.String())
	for i := range home {
		if down[i] != home[i] {
			t.Fatalf("row %d: down %q home %q\n%q", i, down[i], home[i], down[:24])
		}
	}
}

func TestScreenPrintKeepsBlockBelow(t *testing.T) {
	var b bytes.Buffer
	s := NewScreen(&b, false)
	s.Bottom([]string{"> "}, 2)
	b.Reset()
	s.Print("hi")
	if got := b.String(); got != "\r\x1b[Jhi\n> \r\x1b[2C" {
		t.Fatalf("got %q", got)
	}
	b.Reset()
	s.Bottom([]string{"> a", "hint"}, 3)
	if got := b.String(); got != "\r\x1b[J> a\nhint\x1b[1A\r\x1b[3C" {
		t.Fatalf("two-line block: %q", got)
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

func TestNarrowedTerminalRedrawsFromTheWrappedStart(t *testing.T) {
	var b strings.Builder
	w := 80
	s := NewScreen(&b, false)
	s.Width = func() int { return w }
	s.Bottom([]string{"> " + strings.Repeat("x", 60), "hint"}, 62)
	w = 40 // the 62-column input line now wraps: the cursor sits one row below its start
	b.Reset()
	s.Bottom([]string{"> " + strings.Repeat("x", 30), "hint"}, 32)
	if !strings.HasPrefix(b.String(), "\x1b[1A\r\x1b[J") {
		t.Fatalf("redraw after narrowing: %q", b.String())
	}
	b.Reset()
	s.Bottom([]string{"> x", "hint"}, 3) // same width: no move
	if !strings.HasPrefix(b.String(), "\r\x1b[J") {
		t.Fatalf("%q", b.String())
	}
}
