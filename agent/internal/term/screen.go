package term

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

type Style int

const (
	Plain Style = iota
	Dim
	Bold
	Green
	Red
	Cyan
	Yellow
	Magenta
	Blue
	Italic
	Marked // a reversed cyan cell: the tool view Ctrl+O acts on
)

var sgr = map[Style]string{Dim: "2", Bold: "1", Green: "32", Red: "31", Cyan: "36", Yellow: "33", Magenta: "35", Blue: "94", Italic: "3", Marked: "7;36"}

// Pos is a point in the history: a line, and a rune offset into its text without escapes.
type Pos struct{ Line, Col int }

// rowRef is what one window row shows: a history line and the runes [start, end) of its text.
type rowRef struct{ line, start, end int }

// Screen is the chat's full-screen display, on the terminal's alternate screen: a window over the history with a
// block (the input line and the lines under it) below it. While the history is shorter than the window the block
// follows it, so a new session looks like a plain prompt; after that the block sits on the bottom rows. Every
// redraw places rows by absolute position and never prints a newline, so the screen never scrolls and nothing
// leaks into the terminal's own scrollback. The history is the scrollback: the wheel and PageUp move the window.
type Screen struct {
	mu    sync.Mutex
	w     io.Writer
	color bool
	title string            // of the tab, as last set (Title)
	away  bool              // the terminal said that the user looks elsewhere (Focus)
	pal   *strings.Replacer // the light palette once the terminal says its background is light
	side  []string          // the side panel's lines (SetSide)
	block []string
	row   int // the cursor: its line in block, and column
	col   int
	hist  []string // every line printed, styled as written
	cnt   []int    // display rows of each hist line at width cntW
	cntW  int
	off   int      // display rows scrolled up from the live tail; 0 = following new output
	a, b  Pos      // selection anchor and head
	sel   bool     // a selection is showing
	took  string   // what Yank copied of it: the block under a selection changes
	rows  []rowRef // the window's rows on screen now, top first (mouse mapping)
	top   int      // the screen row the block starts on now
	rev   uint64   // counts what Shot shows
	hrev  uint64   // counts changes of hist
	wide  bool     // Boxes: a grid has the whole width
	size  [2]int   // width and height at the last full redraw
	// Width and Height are the terminal's size now; nil = asked of stdout.
	Width, Height func() int
	Full          func() int // the terminal's width, when wider than Width: the side panel's room (SetSide)
}

func NewScreen(w io.Writer, color bool) *Screen {
	return &Screen{w: w, color: color}
}

// Open switches to the alternate screen. Close switches back and prints the history there, so the conversation
// stays in the terminal's scrollback after osm ends.
func (s *Screen) Open() {
	s.mu.Lock()
	defer s.mu.Unlock()
	io.WriteString(s.w, "\x1b[?1049h\x1b[H\x1b[2J")
	if s.color {
		io.WriteString(s.w, "\x1b]11;?\x1b\\") // what's the background? The answer comes as a key: LightBg
	}
}

// Title names the terminal's tab or window. The text is cleaned: it can hold what a user pasted.
func (s *Screen) Title(t string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t = Cut(strings.Join(strings.Fields(Clean(t)), " "), 60); s.color && t != s.title {
		s.title = t
		io.WriteString(s.w, "\x1b]0;"+t+"\x1b\\")
	}
}

// lightPal: darker colors for a light background, where the usual palettes' green, yellow, cyan and bright blue
// are pale (Tango's yellow is 2:1 on white; these are 4:1 or more on white, GNOME light and Solarized light).
var lightPal = strings.NewReplacer("\x1b[32m", "\x1b[38;5;28m", "\x1b[33m", "\x1b[38;5;130m",
	"\x1b[36m", "\x1b[38;5;30m", "\x1b[94m", "\x1b[34m")

// Mouse turns mouse reporting on or off. Off hands the mouse back to the terminal, so its own
// selection and Ctrl+Shift+C / Ctrl+Shift+V work the usual way; osm's clicks and wheel stop.
func (s *Screen) Mouse(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if on {
		io.WriteString(s.w, "\x1b[?1000h\x1b[?1002h\x1b[?1006h")
	} else {
		io.WriteString(s.w, "\x1b[?1006l\x1b[?1002l\x1b[?1000l")
	}
}

// Boxes gives a grid of boxes the whole width, side panel included, and reports every move of the mouse if mouse is on.
func (s *Screen) Boxes(on, mouse bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.wide = on
	switch {
	case !mouse:
	case on:
		io.WriteString(s.w, "\x1b[?1003h")
	default: // turning 1003 off turns the others off too
		io.WriteString(s.w, "\x1b[?1003l\x1b[?1000h\x1b[?1002h\x1b[?1006h")
	}
}

// Paint is Style with any SGR parameters.
func (s *Screen) Paint(sgr, untrusted string) string {
	if t := Clean(untrusted); s.color && sgr != "" {
		return "\x1b[" + sgr + "m" + t + "\x1b[0m"
	} else {
		return t
	}
}

// BlockTop is the 1-based screen row of the block's first line.
func (s *Screen) BlockTop() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.top
}

// Clear empties the history (/clear): the window starts over at the top, following new output.
func (s *Screen) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hist, s.cnt, s.off, s.sel = nil, nil, 0, false
	s.hrev++
	s.render()
}

// SetSide sets the side panel's lines, shown from the next frame on when Full leaves room right of Width: a dim
// rule, a space, then each line, which must fit in the rest (Full - Width - 3 columns).
func (s *Screen) SetSide(lines []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.side = lines
}

// Shot is the screen for another display: the whole history, and the block with the cursor's place in it, styled as written.
type Shot struct {
	Hist, Block []string
	Row, Col    int
	rev, hrev   uint64
}

// Shot gives the screen, if it changed since last. Its history is last's if only the block changed.
func (s *Screen) Shot(last Shot) (Shot, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rev == last.rev {
		return last, false
	}
	now := Shot{last.Hist, append([]string(nil), s.block...), s.row, s.col, s.rev, s.hrev}
	if s.hrev != last.hrev {
		now.Hist = append([]string(nil), s.hist...)
	}
	return now, true
}

// Focus notes what the terminal reports: the user came to its window or left it.
func (s *Screen) Focus(in bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.away = !in
}

// Attention calls a user who looks elsewhere: the bell, which marks the tab or the window, and a notification on
// the desktop. Nothing when they look at osm, or when the terminal never said where they look.
func (s *Screen) Attention(text string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.color || !s.away {
		return
	}
	text = Cut(strings.Join(strings.Fields(Clean(text)), " "), 120)
	io.WriteString(s.w, "\a")
	if tool, err := exec.LookPath("notify-send"); err == nil && os.Getenv("SSH_CONNECTION") == "" {
		if cmd := exec.Command(tool, "-a", "osm", "--", "osm", text); cmd.Start() == nil {
			go cmd.Wait()
		}
		return
	}
	io.WriteString(s.w, "\x1b]9;osm: "+text+"\x1b\\") // far away or no such tool: the terminal's own notification, where it has one
}

// Light switches to the light palette and redraws; lines printed before change too, as they are written out.
func (s *Screen) Light() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pal = lightPal
	s.render()
}

// out writes to the terminal, in the light palette when it is on. Caller holds s.mu.
func (s *Screen) out(t string) {
	if s.pal != nil {
		t = s.pal.Replace(t)
	}
	io.WriteString(s.w, t)
}

func (s *Screen) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	var b strings.Builder
	b.WriteString("\x1b[?1049l")
	for _, l := range s.hist {
		b.WriteString(l + "\x1b[0m\n")
	}
	s.out(b.String())
}

func (s *Screen) dims() (w, h int) {
	w, h = 80, 24
	if s.wide && s.Full != nil {
		w = s.Full()
	} else if s.Width != nil {
		w = s.Width()
	} else {
		w = Width(1)
	}
	if s.Height != nil {
		h = s.Height()
	} else {
		h = Height(1)
	}
	return max(w, 10), max(h, 2)
}

// BlockRows is how many lines the bottom block takes now.
func (s *Screen) BlockRows() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.block)
}

// HistLen and Offset: the history's length and how far it is scrolled up (0 = live tail).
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

// Print adds lines to the history and returns the index of the first. Scrolled up, the view stays put.
// Text from a model, a tool or a server must go through Style first.
func (s *Screen) Print(lines ...string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	w, _ := s.dims()
	s.recount(w)
	first := len(s.hist)
	s.hrev++
	for _, l := range lines {
		s.hist = append(s.hist, l)
		s.cnt = append(s.cnt, rowCount(l, w))
		if s.off > 0 {
			s.off += s.cnt[len(s.cnt)-1]
		}
	}
	s.render()
	return first
}

// Bottom replaces the block; the cursor goes to column col of its first line. Only the block is redrawn when
// nothing else changed (the spinner redraws ten times a second).
func (s *Screen) Bottom(lines []string, col int) { s.BottomAt(lines, 0, col) }

// BottomAt is Bottom with the cursor on lines[row].
func (s *Screen) BottomAt(lines []string, row, col int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	same := len(lines) == len(s.block)
	s.block, s.row, s.col = lines, row, col
	s.rev++
	if w, h := s.dims(); !same || s.size != [2]int{w, h} {
		s.render()
		return
	}
	var b strings.Builder
	s.drawBlock(&b, s.size[1])
	s.out(b.String())
}

// Scroll moves the window up (positive) or down by display rows, clamped to the history.
func (s *Screen) Scroll(rows int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.off = max(0, s.off+rows) // render clamps the top
	s.render()
}

// Follow returns to the live tail.
func (s *Screen) Follow() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.off != 0 {
		s.off = 0
		s.render()
	}
}

// Splice replaces hist[start:start+oldLen] with lines (expand or collapse a tool view in place) and returns the
// new span length. The window keeps its top row, so the line clicked stays under the mouse; if the view starts
// above the window, the window moves up to it. The selection is dropped: the lines under it moved. Lines that
// take the same rows as before are replaced where they are: no scrolling, the selection kept.
func (s *Screen) Splice(start, oldLen int, lines []string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	w, h := s.dims()
	s.recount(w)
	s.hrev++
	start = min(max(start, 0), len(s.hist))
	if oldLen < 0 || start+oldLen > len(s.hist) {
		oldLen = len(s.hist) - start
	}
	win := max(1, h-len(s.block))
	total, at := 0, 0
	for i, n := range s.cnt {
		if i == start {
			at = total
		}
		total += n
	}
	if start == len(s.cnt) {
		at = total
	}
	topRow := min(at, max(0, total-win-min(s.off, max(0, total-win))))
	counts := make([]int, len(lines))
	same := len(lines) == oldLen // a restyle (a mark moved, a question answered): the same rows, nothing scrolls
	for i, l := range lines {
		counts[i] = rowCount(l, w)
		same = same && counts[i] == s.cnt[start+i]
	}
	if same {
		copy(s.hist[start:], lines)
		s.render()
		return len(lines)
	}
	s.hist = append(append(append([]string(nil), s.hist[:start]...), lines...), s.hist[start+oldLen:]...)
	s.cnt = append(append(append([]int(nil), s.cnt[:start]...), counts...), s.cnt[start+oldLen:]...)
	total = 0
	for _, n := range s.cnt {
		total += n
	}
	s.off = max(0, total-win-topRow)
	s.sel = false
	s.render()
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

// Style cleans untrusted text and colors it (no color when disabled, e.g. NO_COLOR).
func (s *Screen) Style(st Style, untrusted string) string {
	t := Clean(untrusted)
	if !s.color || st == Plain {
		return t
	}
	return "\x1b[" + sgr[st] + "m" + t + "\x1b[0m"
}

// recount redoes the row counts after the width changed. Caller holds s.mu.
func (s *Screen) recount(w int) {
	if w == s.cntW && len(s.cnt) == len(s.hist) {
		return
	}
	s.cnt, s.cntW = s.cnt[:0], w
	for _, l := range s.hist {
		s.cnt = append(s.cnt, rowCount(l, w))
	}
}

// render redraws the window and the block. Caller holds s.mu.
func (s *Screen) render() {
	s.rev++
	w, h := s.dims()
	s.recount(w)
	win := max(1, h-len(s.block))
	total := 0
	for _, n := range s.cnt {
		total += n
	}
	s.off = min(s.off, max(0, total-win))
	shown := min(win, total)
	topRow := total - shown - s.off
	i, row := 0, 0
	for i < len(s.cnt) && row+s.cnt[i] <= topRow { // the line holding the window's first row
		row += s.cnt[i]
		i++
	}
	skip := topRow - row
	var b strings.Builder
	b.WriteString("\x1b[?2026h") // synchronized update, where the terminal has it: no half-drawn frames
	s.rows = s.rows[:0]
	for ; i < len(s.hist) && len(s.rows) < shown; i++ {
		sa, sb := s.selIn(i)
		texts, starts := layout(s.hist[i], w, sa, sb)
		for k := skip; k < len(texts) && len(s.rows) < shown; k++ {
			end := math.MaxInt
			if k+1 < len(starts) {
				end = starts[k+1]
			}
			s.rows = append(s.rows, rowRef{i, starts[k], end})
			fmt.Fprintf(&b, "\x1b[%d;1H\x1b[2K%s\x1b[0m", len(s.rows), texts[k])
		}
		skip = 0
	}
	s.top, s.size = len(s.rows)+1, [2]int{w, h}
	s.drawBlock(&b, h)
	b.WriteString("\x1b[?2026l")
	s.out(b.String())
}

// drawBlock draws the block from row s.top, clears what is under it, and parks the cursor on its first line.
func (s *Screen) drawBlock(b *strings.Builder, h int) {
	for k := range s.block {
		l := s.marked(inBlock + k - len(s.block))
		fmt.Fprintf(b, "\x1b[%d;1H\x1b[2K%s", s.top+k, l)
	}
	if r := s.top + len(s.block); r <= h {
		fmt.Fprintf(b, "\x1b[%d;1H\x1b[J", r)
	}
	if w := s.size[0]; s.Full != nil && s.Full() > w+2 { // the side panel, on every row, right of a blank column
		for r := 1; r <= h; r++ {
			l := ""
			if r <= len(s.side) {
				l = s.marked(inSide + r - 1)
			}
			fmt.Fprintf(b, "\x1b[%d;%dH\x1b[K%s %s\x1b[0m", r, w+2, s.Style(Dim, "│"), l)
		}
	}
	fmt.Fprintf(b, "\x1b[%d;%dH", s.top+s.row, s.col+1)
}

// layout splits a styled line into display rows of width w, each starting with the styles still open, and says
// which rune of the text (escapes not counted) starts each row. Runes [sa, sb) are shown reversed (the selection).
// Tabs become spaces to the next stop of 8.
func layout(l string, w, sa, sb int) (rows []string, starts []int) {
	var b strings.Builder
	open := "" // style sequences since the last reset, re-opened on a wrapped row
	col, n, rev := 0, 0, false
	starts = []int{0}
	setRev := func(on bool) {
		if on != rev {
			rev = on
			b.WriteString(map[bool]string{true: "\x1b[7m", false: "\x1b[27m"}[on])
		}
	}
	for i := 0; i < len(l); {
		if l[i] == 0x1b && i+1 < len(l) && l[i+1] == '[' {
			j := i + 2
			for j < len(l) && (l[j] < 0x40 || l[j] > 0x7e) {
				j++
			}
			seq := l[i:min(j+1, len(l))]
			b.WriteString(seq)
			if seq == "\x1b[0m" || seq == "\x1b[m" {
				open = ""
				if rev {
					b.WriteString("\x1b[7m")
				}
			} else {
				open += seq
			}
			i += len(seq)
			continue
		}
		r, size := utf8.DecodeRuneInString(l[i:])
		rw := RuneWidth(r)
		if r == '\t' {
			rw = 8 - col%8
		}
		if col+rw > w && col > 0 {
			rows = append(rows, b.String()+"\x1b[0m")
			b.Reset()
			b.WriteString(open)
			if rev {
				b.WriteString("\x1b[7m")
			}
			starts, col = append(starts, n), 0
			if r == '\t' {
				rw = 8
			}
		}
		setRev(sa >= 0 && n >= sa && n < sb)
		if r == '\t' {
			b.WriteString(strings.Repeat(" ", min(rw, w-col)))
		} else {
			b.WriteString(l[i : i+size])
		}
		col, n, i = col+rw, n+1, i+size
	}
	setRev(false)
	return append(rows, b.String()), starts
}

func rowCount(l string, w int) int {
	_, starts := layout(l, w, -1, -1)
	return len(starts)
}

// DispRows: terminal rows one styled hist line takes at width w.
func DispRows(l string, w int) int { return rowCount(l, max(w, 1)) }

// plain is a hist line's text without escapes, as runes.
func plain(l string) []rune { return []rune(stripANSI([]string{l})[0]) }

// A Pos on the block has a Line under inBlock, counted from the block's end (more history or a taller block doesn't move
// it); one on the side panel has inSide and its row.
const inBlock, inSide = 1 << 30, 1 << 28

func sideLine(i int) bool { return i >= inSide && i < inSide<<1 }

// Together: one selection can hold both. The side panel is beside the rest, not after it.
func Together(a, b Pos) bool { return sideLine(a.Line) == sideLine(b.Line) }

// line is the styled line a Pos.Line names, "" when it is gone. Caller holds s.mu.
func (s *Screen) line(i int) string {
	from := s.hist
	if sideLine(i) {
		from, i = s.side, i-inSide
	} else if i >= inBlock/2 {
		from, i = s.block, i-inBlock+len(s.block)
	}
	if i < 0 || i >= len(from) {
		return ""
	}
	return from[i]
}

// marked is a line of the block or the side panel with its selected part reversed. Caller holds s.mu.
func (s *Screen) marked(i int) string {
	l := s.line(i)
	if sa, sb := s.selIn(i); sa >= 0 {
		rows, _ := layout(l, math.MaxInt, sa, sb)
		return rows[0]
	}
	return l
}

// At maps a 1-based terminal cell to what is there: the history, the block or the side panel. ok=false on empty rows.
// Past a row's text it is the row's end.
func (s *Screen) At(x, y int) (Pos, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.at(x, y)
}

// at is At with s.mu held.
func (s *Screen) at(x, y int) (Pos, bool) {
	ref := rowRef{0, 0, math.MaxInt}
	switch w := s.size[0]; {
	case y < 1:
		return Pos{}, false
	case x > w:
		if s.Full == nil || s.Full() <= w+2 || y > len(s.side) {
			return Pos{}, false
		}
		ref.line, x = inSide+y-1, x-w-3 // after "│ "
	case y <= len(s.rows):
		ref = s.rows[y-1]
	case y >= s.top && y < s.top+len(s.block):
		ref.line = inBlock + y - s.top - len(s.block)
	default:
		return Pos{}, false
	}
	rs := plain(s.line(ref.line))
	col := 0
	for k := ref.start; k < min(ref.end, len(rs)); k++ {
		rw := RuneWidth(rs[k])
		if rs[k] == '\t' {
			rw = 8 - col%8
		}
		if col+rw > x-1 {
			return Pos{ref.line, k}, true
		}
		col += rw
	}
	return Pos{ref.line, min(ref.end, len(rs))}, true
}

var linkRE = regexp.MustCompile(`https?://[^\s<>"'` + "`" + `]+`)

// LinkAt: the http(s) link under a 1-based terminal cell, "" when the cell is not on one. A link that
// wraps over display rows still counts: the whole history line is searched, not the row.
func (s *Screen) LinkAt(x, y int) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.at(x, y)
	if !ok {
		return ""
	}
	line := string(plain(s.line(p.Line)))
	for _, m := range linkRE.FindAllStringIndex(line, -1) {
		url := strings.TrimRight(line[m[0]:m[1]], ".,;:!?")
		for len(url) > 0 && strings.ContainsRune(")]}", rune(url[len(url)-1])) &&
			strings.Count(url, string(url[len(url)-1])) > strings.Count(url, map[byte]string{')': "(", ']': "[", '}': "{"}[url[len(url)-1]]) {
			url = url[:len(url)-1]
		}
		start := utf8.RuneCountInString(line[:m[0]])
		if p.Col >= start && p.Col < start+utf8.RuneCountInString(url) {
			return url
		}
	}
	return ""
}

// Rows is how many rows can be selected: the history's and the block's.
func (s *Screen) Rows() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.top + len(s.block) - 1
}

// ContentRows is how many window rows show history now (rows 1..n; the block starts under them).
func (s *Screen) ContentRows() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.rows)
}

// Select highlights from a to b (either order), the rune under b included; a == b is no selection (a click).
func (s *Screen) Select(a, b Pos) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.a, s.b, s.sel, s.took = a, b, a != b, ""
	s.render()
}

// ClearSelection removes the highlight.
func (s *Screen) ClearSelection() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sel {
		s.sel = false
		s.render()
	}
}

// span is the selection as [lo, hi) in rune positions; ok=false when there is none.
func (s *Screen) span() (lo, hi Pos, ok bool) {
	if !s.sel {
		return Pos{}, Pos{}, false
	}
	lo, hi = s.a, s.b
	if hi.Line < lo.Line || hi.Line == lo.Line && hi.Col < lo.Col {
		lo, hi = hi, lo
	}
	return lo, Pos{hi.Line, hi.Col + 1}, true
}

// Selection reports the highlighted range as [lo, hi); ok=false when nothing is highlighted.
func (s *Screen) Selection() (lo, hi Pos, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.span()
}

// selIn: the selected runes of line i as [sa, sb), or -1, -1. Caller holds s.mu.
func (s *Screen) selIn(i int) (sa, sb int) {
	lo, hi, ok := s.span()
	if !ok || i < lo.Line || i > hi.Line {
		return -1, -1
	}
	sa, sb = 0, math.MaxInt
	if i == lo.Line {
		sa = lo.Col
	}
	if i == hi.Line {
		sb = hi.Col
	}
	return sa, sb
}

// YankResult: where the copy actually landed, so the hint can say it instead of
// the user guessing. OSC52 always goes out; the rest are best effort.
type YankResult struct {
	Text string
	OSC  bool   // the sequence went out (terminal may or may not take it)
	Tmux string // "tmux" when load-buffer worked, "" when not in tmux or it failed
	Sys  string // the clipboard tool that took it (xclip, wl-copy, ...), "" when none
}

// Yank copies the selection's text everywhere it can land: OSC 52 for the terminal (VTE ignores it), tmux's
// buffer when inside tmux, and the system clipboard via the first tool found (wl-copy/xclip/xsel/pbcopy/clip.exe).
// No selection = empty Text.
func (s *Screen) Yank() YankResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	lo, hi, ok := s.span()
	if !ok {
		return YankResult{}
	}
	if s.took != "" {
		return s.copy(s.took)
	}
	var parts []string
	for i := lo.Line; i <= hi.Line; i++ {
		if i >= len(s.hist) && i < inSide { // from the history on to the block
			i = inBlock - len(s.block)
		}
		rs := plain(s.line(i))
		a, b := 0, len(rs)
		if i == lo.Line {
			a = min(lo.Col, len(rs))
		}
		if i == hi.Line {
			b = min(hi.Col, len(rs))
		}
		parts = append(parts, string(rs[a:max(a, b)]))
	}
	s.took = strings.Join(parts, "\n")
	return s.copy(s.took)
}

// Copy puts text on the clipboards the way Yank does (a whole tool view, not only what is on screen).
func (s *Screen) Copy(text string) YankResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.copy(text)
}

// copy: OSC 52, tmux's buffer and the first clipboard tool on PATH. Caller holds s.mu.
func (s *Screen) copy(text string) YankResult {
	r := YankResult{Text: text, OSC: true}
	io.WriteString(s.w, "\x1b]52;c;"+base64.StdEncoding.EncodeToString([]byte(r.Text))+"\x1b\\")
	if os.Getenv("TMUX") != "" {
		cmd := exec.Command("tmux", "load-buffer", "-")
		cmd.Stdin = strings.NewReader(r.Text)
		if cmd.Run() == nil {
			r.Tmux = "tmux"
		}
	}
	r.Sys = copySystem(r.Text)
	return r
}

// clipTools: the system clipboard's tools, in the order copies try them.
var clipTools = [][]string{{"wl-copy"}, {"xclip", "-selection", "clipboard"}, {"xsel", "--clipboard", "--input"},
	{"pbcopy"}, {"clip.exe"}}

// ClipboardTool: the first clipboard tool on PATH, the one copies use; "" if none.
func ClipboardTool() string {
	for _, c := range clipTools {
		if _, err := exec.LookPath(c[0]); err == nil {
			return c[0]
		}
	}
	return ""
}

// pasteTools: what reads the clipboard, in the same order (powershell.exe: Windows, from WSL).
var pasteTools = [][]string{{"wl-paste", "--no-newline", "--type", "text"}, {"xclip", "-selection", "clipboard", "-o"},
	{"xsel", "--clipboard", "--output"}, {"pbpaste"}, {"powershell.exe", "-NoProfile", "-Command", "Get-Clipboard"}}

// Clipboard gives the system clipboard's text; "" if it has none or no tool can read it.
func Clipboard() string {
	for _, c := range pasteTools {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second) // the program that holds it may hang
		b, err := exec.CommandContext(ctx, c[0], c[1:]...).Output()
		cancel()
		if err == nil {
			return string(b)
		}
	}
	return ""
}

// copySystem feeds text to the first clipboard tool on PATH; returns its name or "".
func copySystem(text string) string {
	for _, c := range clipTools {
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

// Find returns where q occurs in the history (any case), in order: the line, and the rune column it starts at.
func (s *Screen) Find(q string) []Pos {
	s.mu.Lock()
	defer s.mu.Unlock()
	return find(s.hist, q, 0)
}

// find: q's matches in lines, numbered from first.
func find(lines []string, q string, first int) []Pos {
	qs := []rune(strings.ToLower(q))
	var out []Pos
	if len(qs) == 0 {
		return nil
	}
	for i, l := range lines {
		rs := []rune(strings.ToLower(string(plain(l))))
		for c := 0; c+len(qs) <= len(rs); c++ {
			if string(rs[c:c+len(qs)]) == string(qs) {
				out = append(out, Pos{first + i, c})
				c += len(qs) - 1
			}
		}
	}
	return out
}

// FindIn reports whether q occurs in any of lines (any case): the chat's hidden tool-view text.
func FindIn(lines []string, q string) bool { return len(find(lines, q, 0)) > 0 }

// Reveal scrolls so history line i is on screen: unchanged if it already is, else a third of the way down.
func (s *Screen) Reveal(i int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w, h := s.dims()
	s.recount(w)
	if i < 0 || i >= len(s.cnt) {
		return
	}
	win, total, row := max(1, h-len(s.block)), 0, 0
	for k, n := range s.cnt {
		if k == i {
			row = total
		}
		total += n
	}
	shown := min(win, total)
	top := total - shown - min(s.off, max(0, total-win))
	if row >= top && row+s.cnt[i] <= top+shown {
		return
	}
	s.toRow(row-win/3, total, win)
}

// ScrollTo puts history line i on the window's first row (or as close as the history allows).
func (s *Screen) ScrollTo(i int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w, h := s.dims()
	s.recount(w)
	total, row := 0, 0
	for k, n := range s.cnt {
		if k == i {
			row = total
		}
		total += n
	}
	s.toRow(row, total, max(1, h-len(s.block)))
}

// toRow scrolls so display row r is the window's first. Caller holds s.mu.
func (s *Screen) toRow(r, total, win int) {
	s.off = min(max(0, total-min(win, total)-max(0, r)), max(0, total-win))
	s.render()
}

// TopLine: the history line at the window's first row (-1: empty).
func (s *Screen) TopLine() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.rows) == 0 {
		return -1
	}
	return s.rows[0].line
}
