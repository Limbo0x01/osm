package term

import (
	"bytes"
	"os"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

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
	if !strings.Contains(buf.String(), "\r\x1b[Jl1\nl2\n>") { // replay: home, window l1..l2, block
		t.Fatalf("replay up:\n%q", buf.String())
	}
	s.Scroll(-99) // clamp at the live tail
	if s.Offset() != 0 {
		t.Fatalf("off after down: %d", s.Offset())
	}
	s.Scroll(99) // clamp at the top of history
	if s.Offset() != 4 {
		t.Fatalf("off at top: %d", s.Offset())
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
