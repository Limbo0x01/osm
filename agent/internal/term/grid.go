package term

import (
	"fmt"
	"slices"
	"strings"
)

// Box is how an Item looks in a List that is a grid of boxes: every item has one, and the list fills the screen.
type Box struct {
	Name, Tag string
	Color     string // SGR parameters, e.g. 38;5;160
	// The picture: at most 28 x 13, 19 x 8, and 11 x 5 for a small terminal. Only Small must be there.
	Huge, Large, Small []string
}

const (
	minBoxW, boxH0 = 15, 10 // the least for a small picture, two lines of name, the tag and the border
)

// grid: where the boxes are on the screen now, for the mouse, and what it did.
type grid struct {
	cols, w, h, left, first, rows int // first: the first row of boxes shown, of rows
	hover, clicked                int // box + 1, 0 = none
}

// Boxed: the list is a grid of boxes.
func (l *List) Boxed() bool { return len(l.Items) > 0 && l.Items[0].Box != nil }

// boxAt: the box at a 1-based cell of the drawn grid, -1 between and outside them.
func (l *List) boxAt(x, y int) int {
	g := l.grid
	x, y = x-1-g.left, y-2 // under the title
	if g.w == 0 || x < 0 || y < 0 || y/g.h >= g.rows || x/(g.w+1) >= g.cols || x%(g.w+1) == g.w {
		return -1
	}
	if i := (g.first+y/g.h)*g.cols + x/(g.w+1); i < len(l.Items) {
		return i
	}
	return -1
}

// handleBoxes is Handle for a grid. A click selects a box, a second one on it picks it, as Enter does.
func (l *List) handleBoxes(k Key) (done bool, pick *Item) {
	to, n := l.sel, len(l.Items)
	switch k.Code {
	case Left: // past an end, on to the other one
		to = (to + n - 1) % n
	case Right, Tab:
		to = (to + 1) % n
	case Up, WheelUp:
		to -= max(1, l.grid.cols)
	case Down, WheelDn:
		to += max(1, l.grid.cols)
	case Home:
		to = 0
	case End:
		to = n - 1
	case Hover:
		l.grid.hover = l.boxAt(k.X, k.Y) + 1
	case Click:
		i := l.boxAt(k.X, k.Y)
		if i < 0 {
			break
		}
		if l.grid.clicked == i+1 && l.sel == i {
			return true, &l.Items[i]
		}
		to, l.grid.clicked = i, i+1
	case Enter:
		return true, &l.Items[l.sel]
	case Esc, CtrlC:
		return true, nil
	case Rune:
		if i := int(k.Rune-'0'+9) % 10; k.Rune >= '0' && k.Rune <= '9' && i < n { // 0 is the tenth
			return true, &l.Items[i]
		}
	}
	if to >= 0 && to < n {
		l.sel = to
	}
	return false, nil
}

// DrawBoxes draws the grid in at most height lines, none wider than width. All boxes have one size and together fill
// the screen; where they can't all show their picture, the rows scroll with the selection.
func (l *List) DrawBoxes(width, height int, paint func(sgr, text string) string) []string {
	n, room := len(l.Items), height-3 // the title and two lines under the boxes
	l.sel = min(max(l.sel, 0), n-1)
	all := []int{(n + 1) / 2, 2, 1}
	if n < 5 {
		all = []int{n, 1}
	}
	boxW := func(cols int) int { return (width - cols) / cols } // with a column between two, and the last one of the line free
	all = slices.DeleteFunc(all, func(c int) bool { return boxW(c) < minBoxW })
	if len(all) == 0 || room < 4 { // no room for a box
		l.grid = grid{}
		return []string{paint("1", Cut(fmt.Sprintf("< %d. %s >", l.sel+1, l.Items[l.sel].Box.Name), width))}
	}
	g := grid{cols: all[0], hover: l.grid.hover, clicked: l.grid.clicked}
	for _, c := range all {
		if room/((n+c-1)/c) >= boxH0 {
			g.cols = c
			break
		}
	}
	total := (n + g.cols - 1) / g.cols
	g.rows = min(total, max(1, room/boxH0))
	g.w, g.h = boxW(g.cols), room/g.rows
	g.left = (width - g.cols*(g.w+1)) / 2
	at := l.sel / g.cols
	g.first = min(max(l.grid.first, at-g.rows+1, 0), at, total-g.rows)
	l.grid = g

	art := (*Box).small // one size for all boxes: the largest that fits every one
	for _, size := range []func(*Box) []string{(*Box).huge, (*Box).large} {
		if !slices.ContainsFunc(l.Items, func(it Item) bool {
			a := size(it.Box)
			return len(a) == 0 || artWidth(a) > g.w-2 || len(a)+len(wrap(it.Box.Name, g.w-2))+1 > g.h-2
		}) {
			art = size
			break
		}
	}
	tall := 0
	for _, it := range l.Items {
		tall = max(tall, len(art(it.Box)))
	}
	out := []string{paint("1", Cut(strings.Repeat(" ", g.left)+l.Title, width))}
	for r := g.first; r < g.first+g.rows; r++ {
		lines := make([]string, g.h)
		for i := r * g.cols; i < min(n, (r+1)*g.cols); i++ {
			pic := art(l.Items[i].Box) // as tall as the tallest, so that the names are in line
			pic = slices.Concat(make([]string, (tall-len(pic))/2), pic, make([]string, (tall-len(pic)+1)/2))
			for k, s := range l.Items[i].Box.draw(pic, i+1, g.w, g.h, i == l.sel, i == g.hover-1, l.Items[i].Now, paint) {
				if i > r*g.cols {
					s = " " + s
				}
				lines[k] += s
			}
		}
		for _, s := range lines {
			out = append(out, strings.Repeat(" ", g.left)+s)
		}
	}
	hint := "arrows move · Enter picks · 1-9, 0 · click, and again to pick · Esc goes back"
	if g.rows < total {
		hint = fmt.Sprintf("row %d of %d · ", at+1, total) + hint
	}
	about := l.Items[l.sel]
	return append(out, paint("1;"+about.Box.Color, Cut(strings.Repeat(" ", g.left)+about.Label+": "+about.Detail, width)), paint("2", Cut(strings.Repeat(" ", g.left)+hint, width)))
}

func (b *Box) huge() []string  { return b.Huge }
func (b *Box) large() []string { return b.Large }
func (b *Box) small() []string { return b.Small }

func artWidth(art []string) (w int) {
	for _, s := range art {
		w = max(w, StrWidth(s))
	}
	return w
}

// draw gives the lines of one box, each w columns wide. Selected: a double border, so that it also shows without colors.
func (b *Box) draw(art []string, no, w, h int, sel, hover, now bool, paint func(sgr, text string) string) []string {
	edge, border := []rune("┌─┐│└┘"), "2"
	if hover {
		border = b.Color
	}
	if sel {
		edge, border = []rune("╔═╗║╚╝"), "1;"+b.Color
	}
	type line struct{ sgr, text string }
	var in []line
	aw := artWidth(art)
	for _, s := range art {
		in = append(in, line{b.Color, s + strings.Repeat(" ", aw-StrWidth(s))})
	}
	names := wrap(b.Name, w-2)
	name := "1"
	if hover || sel {
		name = "1;" + b.Color
	}
	if sel {
		name += ";7"
	}
	if h-2 > len(in)+len(names)+1 { // a line of air, where there is one
		in = append(in, line{})
	}
	for _, s := range names {
		in = append(in, line{name, s})
	}
	in = append(in, line{"2", b.Tag})
	if over := len(in) - (h - 2); over > 0 { // a tiny box: the name counts most
		in = in[min(over, len(art)):]
		in = in[:min(len(in), h-2)]
	}
	head := fmt.Sprintf(" %d ", no)
	if now {
		head += "✔ "
	}
	bar := func(l, r rune, text string) string {
		return paint(border, string(l)+string(edge[1])+text+strings.Repeat(string(edge[1]), w-3-StrWidth(text))+string(r))
	}
	out, above := []string{bar(edge[0], edge[2], head)}, (h-2-len(in))/2
	for k := range h - 2 {
		s, pad := "", w-2
		if k >= above && k-above < len(in) {
			if t := Cut(in[k-above].text, w-1); t != "" {
				left := (w - 2 - StrWidth(t)) / 2
				s, pad = strings.Repeat(" ", left)+paint(in[k-above].sgr, t), w-2-left-StrWidth(t)
			}
		}
		out = append(out, paint(border, string(edge[3]))+s+strings.Repeat(" ", pad)+paint(border, string(edge[3])))
	}
	return append(out, bar(edge[4], edge[5], ""))
}

// wrap breaks text at its spaces.
func wrap(text string, w int) (out []string) {
	for _, f := range strings.Fields(text) {
		if n := len(out); n > 0 && StrWidth(out[n-1]+" "+f) <= w {
			out[n-1] += " " + f
		} else {
			out = append(out, f)
		}
	}
	return out
}
