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
}

func NewScreen(w io.Writer, color bool) *Screen { return &Screen{w: w, color: color} }

// Print writes lines above the block. Text from a model, a tool or a server must go through Style first.
func (s *Screen) Print(lines ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var b strings.Builder
	b.WriteString("\r\x1b[J")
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
	s.block, s.col = lines, col
	var b strings.Builder
	b.WriteString("\r\x1b[J")
	s.draw(&b)
	io.WriteString(s.w, b.String())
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
