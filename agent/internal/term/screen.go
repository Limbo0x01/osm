package term

import (
	"fmt"
	"io"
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
	mu    sync.Mutex
	w     io.Writer
	color bool
	block []string
	col   int
	rows  int // lines ever printed above the block (absolute row of the next Print's first line)
	// Width, when set, is the terminal's width now. A terminal that got narrower rewraps the block's first line,
	// leaving the cursor rows below its start; the next redraw moves up to that start first.
	Width func() int
	drawW int // the width at the last redraw
}

func NewScreen(w io.Writer, color bool) *Screen { return &Screen{w: w, color: color} }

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

// Print writes lines above the block. Text from a model, a tool or a server must go through Style first.
func (s *Screen) Print(lines ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rows += len(lines)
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
func (s *Screen) home(b *strings.Builder) {
	if s.Width != nil {
		w := s.Width()
		if w > 0 && w < s.drawW && s.col >= w {
			fmt.Fprintf(b, "\x1b[%dA", s.col/w)
		}
		s.drawW = w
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

// Scroll re-emits DEC scrollback scroll (CSI 5~ / 6~) so the wheel works with mouse
// tracking on: the terminal hands wheel events to the app, the app scrolls the buffer.
func (s *Screen) Scroll(lines int) {
	seq := "\x1b[6~" // up
	if lines < 0 {
		seq, lines = "\x1b[5~", -lines // down
	}
	s.Raw([]byte(strings.Repeat(seq, lines)))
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
