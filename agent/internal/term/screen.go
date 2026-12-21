package term

import (
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
)

type Style int

const (
	Plain Style = iota
	Dim
	Bold
	Green
	Red
	Cyan
)

var sgr = map[Style]string{Dim: "2", Bold: "1", Green: "32", Red: "31", Cyan: "36"}

// Screen is the inline display: output scrolls up as usual while a block (the input line and the lines under it)
// stays at the bottom. The cursor always rests on the block's first line, so a redraw needs only relative moves.
// Block lines must fit the width (no wrapping), which Line.View and List.Lines ensure.
type Screen struct {
	mu     sync.Mutex
	w      io.Writer
	color  bool
	block  []string
	col    int
	rows   int      // lines ever printed above the block (absolute row of the next Print's first line)
	hist   []string // every line ever printed, styled as written (the scrollback the wheel replays)
	off    int // scrollback offset in display rows: 0 = live tail, >0 = scrolled up
	winRow int // display rows of the last replay's window (top() clears from here)
	lo, hi int // selection in hist indices, inclusive; lo < 0 = none
	// Width, when set, is the terminal's width now. A terminal that got narrower rewraps the block's first line,
	// leaving the cursor rows below its start; the next redraw moves up to that start first.
	Width func() int
	drawW int // the width at the last redraw
}

func NewScreen(w io.Writer, color bool) *Screen { return &Screen{w: w, color: color, lo: -1, hi: -1} }

// Rows is the absolute row the next Print's first line lands on (1-based, from the top of the
// scrollback): click handlers map a viewport row back to a view by it.
func (s *Screen) Rows() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rows + 1
}

// BlockRows is how many lines the bottom block takes now.
func (s *Screen) BlockRows() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.block)
}

// HistLines is a copy of the history for click/drag row mapping (display rows, not lines).
func (s *Screen) HistLines() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.hist...)
}

// HistLen and Offset: the scrollback bookkeeping click handlers need (Offset 0 = live tail).
func (s *Screen) HistLen() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.hist)
}
func (s *Screen) Offset() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.off
}

// SetSelection marks hist[lo..hi] (inclusive, either order) for highlight; hi < 0 clears it.
// Replays so the highlight shows immediately.
func (s *Screen) SetSelection(lo, hi int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if hi < 0 || lo < 0 {
		s.lo, s.hi = -1, -1
	} else if lo > hi {
		s.lo, s.hi = hi, lo
	} else {
		s.lo, s.hi = lo, hi
	}
	s.replay(&strings.Builder{})
}

// Selection is the current selection, or ok=false when there is none.
func (s *Screen) Selection() (lo, hi int, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lo, s.hi, s.lo >= 0 && s.hi >= s.lo
}

// YankResult: where the copy actually landed, so the hint can say it instead of
// the user guessing. OSC52 always goes out; the rest are best effort.
type YankResult struct {
	Text string
	OSC  bool   // the sequence went out (terminal may or may not take it)
	Tmux string // "tmux" when load-buffer worked, "" when not in tmux or it failed
	Sys  string // the clipboard tool that took it (xclip, wl-copy, ...), "" when none
}

// Yank copies the selection everywhere it can land: OSC 52 for the terminal, tmux's
// buffer when inside tmux (Shift+V pastes it), and the system clipboard via the first
// tool found (wl-copy/xclip/xsel/pbcopy/clip.exe) so Ctrl+Shift+V works even when the
// outer terminal has no OSC 52. Returns the result; no selection = empty Text.
func (s *Screen) Yank() YankResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := YankResult{OSC: true}
	r.Text = s.yankLocked()
	if r.Text == "" {
		return r
	}
	if os.Getenv("TMUX") != "" { // best effort; the OSC 52 above already went out
		if _, err := exec.LookPath("tmux"); err == nil {
			cmd := exec.Command("tmux", "load-buffer", "-")
			cmd.Stdin = strings.NewReader(r.Text)
			if err := cmd.Run(); err == nil {
				r.Tmux = "tmux"
			}
		}
	}
	r.Sys = copySystem(r.Text)
	return r
}

// copySystem feeds text to the first clipboard tool on PATH; returns its name or "".
func copySystem(text string) string {
	for _, c := range [][]string{
		{"wl-copy"}, {"xclip", "-selection", "clipboard"}, {"xsel", "--clipboard", "--input"},
		{"pbcopy"}, {"clip.exe"},
	} {
		if _, err := exec.LookPath(c[0]); err != nil {
			continue
		}
		cmd := exec.Command(c[0], c[1:]...)
		cmd.Stdin = strings.NewReader(text)
		if err := cmd.Run(); err == nil {
			return c[0]
		}
	}
	return ""
}

// YankOSC writes the selection as OSC 52 only (no subprocess): the live-copy path for
// drag motion, where the user moves fast and tmux load-buffer would thrash. Release
// and single clicks use Yank() for the tmux buffer too.
func (s *Screen) YankOSC() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.yankLocked()
}

// yankLocked writes the selection as one OSC 52 sequence. Caller holds s.mu.
func (s *Screen) yankLocked() string {
	if s.lo < 0 || s.hi < s.lo || len(s.hist) == 0 {
		return ""
	}
	lo := max(0, min(s.lo, len(s.hist)-1))
	hi := max(lo, min(s.hi, len(s.hist)-1))
	text := strings.Join(stripANSI(s.hist[lo:hi+1]), "\n") + "\n"
	io.WriteString(s.w, "\x1b]52;c;"+base64.StdEncoding.EncodeToString([]byte(text))+"\x1b\\")
	return text
}

// stripANSI drops SGR/CSI sequences (the styled hist lines) for clipboard text.
func stripANSI(lines []string) []string {
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		var b strings.Builder
		for i := 0; i < len(l); {
			if l[i] == 0x1b && i+1 < len(l) && l[i+1] == '[' {
				j := i + 2
				for j < len(l) && (l[j] < 0x40 || l[j] > 0x7e) {
					j++
				}
				i = min(j+1, len(l)) // skip through the final byte
				continue
			}
			b.WriteByte(l[i])
			i++
		}
		out = append(out, b.String())
	}
	return out
}

// highlight wraps a styled line in reverse video; every reset re-asserts the reverse so
// the line stays highlighted end to end.
func highlight(l string) string {
	return "\x1b[7m" + strings.ReplaceAll(l, "\x1b[0m", "\x1b[0m\x1b[7m") + "\x1b[0m"
}

// Print writes lines above the block. Text from a model, a tool or a server must go through Style first.
func (s *Screen) Print(lines ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rows += len(lines)
	s.hist = append(s.hist, lines...)
	if s.off > 0 { // scrolled up: the new lines land below the view, replay keeps the view put
		s.replay(&strings.Builder{})
		return
	}
	var b strings.Builder
	s.home(&b)
	for _, l := range lines {
		b.WriteString(l + "\n")
	}
	s.draw(&b)
	io.WriteString(s.w, b.String())
}

// Bottom replaces the block; the cursor goes to column col of its first line.
func (s *Screen) Bottom(lines []string, col int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var b strings.Builder
	s.home(&b)
	s.block, s.col = lines, col
	s.draw(&b)
	io.WriteString(s.w, b.String())
}

// home moves to the block's start and clears it (and everything under it).
// shortcut: assumes the terminal rewraps on resize, as VTE, kitty, iTerm and Windows Terminal do.
func (s *Screen) home(b *strings.Builder) { s.top(b, 0) }

// top moves up n rows from the block start (the window's top, for replay), then clears
// from there to the end of the screen. The window sits exactly n rows above the block.
func (s *Screen) top(b *strings.Builder, n int) {
	if s.Width != nil {
		w := s.Width()
		if w > 0 && w < s.drawW && s.col >= w {
			fmt.Fprintf(b, "\x1b[%dA", s.col/w)
		}
		s.drawW = w
	}
	if n > 0 {
		fmt.Fprintf(b, "\x1b[%dA", n)
	}
	b.WriteString("\r\x1b[J")
}

func (s *Screen) draw(b *strings.Builder) {
	if len(s.block) == 0 {
		return
	}
	b.WriteString(strings.Join(s.block, "\n"))
	if n := len(s.block) - 1; n > 0 {
		fmt.Fprintf(b, "\x1b[%dA", n)
	}
	b.WriteString("\r")
	if s.col > 0 {
		fmt.Fprintf(b, "\x1b[%dC", s.col)
	}
}

// Style cleans untrusted text and colors it (no color when disabled, e.g. NO_COLOR).
func (s *Screen) Style(st Style, untrusted string) string {
	t := Clean(untrusted)
	if !s.color || st == Plain {
		return t
	}
	return "\x1b[" + sgr[st] + "m" + t + "\x1b[0m"
}

// Raw writes bytes straight through (scrollback scroll sequences, terminal modes).
func (s *Screen) Raw(b []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	io.WriteString(s.w, string(b))
}

// DispRows: terminal rows one styled hist line takes at width w (SGR-stripped,
// wrapped). Hist lines are not terminal rows: the banner wraps, long tool output wraps.
func DispRows(l string, w int) int {
	if w < 1 {
		w = 80
	}
	return max(1, (StrWidth(stripANSI([]string{l})[0])+w-1)/w)
}

// windowStart is the first hist line the viewport shows: the line whose display
// rows contain topRow, topRow = total display rows - win - off (off rows above the
// live tail, clamped at the top of history). The block is always at row win+1.
func (s *Screen) windowStart(w, win int) (start, rows int) {
	total := 0
	for _, l := range s.hist {
		total += DispRows(l, w)
	}
	topRow := max(0, total-win-s.off)
	rows = 0
	for i, l := range s.hist {
		h := DispRows(l, w)
		rows += h
		if rows > topRow {
			return i, rows
		}
	}
	return len(s.hist), rows
}

// replay redraws the visible window from hist, then the block. Called from Print
// (when scrolled) and Scroll. The window is a sliding viewport of win display rows
// over the history (see windowStart): scrolling only moves it, lines never vanish
// and come back on the way down. It clears win rows above the block (the old window
// never exceeds win rows, so its top is always covered) and writes the window.
func (s *Screen) replay(b *strings.Builder) {
	w := 80
	if s.Width != nil && s.Width() > 0 {
		w = s.Width()
	}
	win := Height(1) - len(s.block)
	if win < 1 {
		win = 1
	}
	start, _ := s.windowStart(w, win)
	s.top(b, max(win, s.winRow)) // clear from the previous window's top, overshoot included
	rows := 0
	for i := start; i < len(s.hist); i++ {
		l := s.hist[i]
		if s.lo >= 0 && i >= s.lo && i <= s.hi {
			l = highlight(l)
		}
		b.WriteString(l + "\n")
		rows += DispRows(l, w)
		if rows >= win {
			break // window full; the rest is below the fold, back when you scroll down
		}
	}
	s.winRow = rows
	s.draw(b)
	io.WriteString(s.w, b.String())
}

// Scroll moves the scrollback offset (positive = up, in display rows) and replays.
// The terminal hands wheel events to the app under mouse tracking, so the app
// scrolls its own history; off clamps at the top of history.
func (s *Screen) Scroll(lines int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w := 80
	if s.Width != nil && s.Width() > 0 {
		w = s.Width()
	}
	total := 0
	for _, l := range s.hist {
		total += DispRows(l, w)
	}
	s.off = max(0, min(s.off+lines, total))
	s.replay(&strings.Builder{})
}

// Splice replaces hist[start:start+oldLen] with lines in place (expand/collapse a tool
// view without appending a duplicate) and replays. Returns the new span length.
func (s *Screen) Splice(start, oldLen int, lines []string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if start < 0 {
		start = 0
	}
	if start > len(s.hist) {
		start = len(s.hist)
	}
	if oldLen < 0 || start+oldLen > len(s.hist) {
		oldLen = len(s.hist) - start
	}
	n := append(append(s.hist[:start], lines...), s.hist[start+oldLen:]...)
	s.hist = n
	s.rows = len(n)
	s.off = max(0, min(s.off, len(n)))
	s.replay(&strings.Builder{})
	return len(lines)
}

// Cursor shows or hides the terminal cursor (hidden while a job runs).
func (s *Screen) Cursor(show bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if show {
		io.WriteString(s.w, "\x1b[?25h")
	} else {
		io.WriteString(s.w, "\x1b[?25l")
	}
}
