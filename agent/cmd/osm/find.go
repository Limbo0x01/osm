package main

import (
	"cmp"
	"fmt"
	"slices"

	"osm/internal/term"
)

// hit: one search match. view >= 0: the match is in that closed tool view's hidden text (at is its "+N lines"
// line); going to it opens the view.
type hit struct {
	at   term.Pos
	view int
}

// find is Ctrl+F: type to search the conversation (any case). The newest match shows first; Enter or ↑ goes to
// the older one, ↓ to the newer, Esc ends it (the match stays highlighted, so a right click copies it).
// The terminal's own search can't see osm's full screen, so this is the way to search it.
func (c *chat) find() {
	q := term.Line{Prompt: "find: "}
	var hits []hit
	cur := -1
	search := func() {
		hits = nil
		for _, p := range c.scr.Find(q.Text()) {
			hits = append(hits, hit{p, -1})
		}
		c.vmu.Lock()
		for i, v := range c.views {
			if !v.open && q.Text() != "" && (len(v.cmd) > 1 && term.FindIn(v.cmd[1:], q.Text()) ||
				len(v.out) > viewHeadLines && term.FindIn(v.out[viewHeadLines:], q.Text())) {
				hits = append(hits, hit{term.Pos{Line: v.start + v.span - 1}, i})
			}
		}
		c.vmu.Unlock()
		slices.SortStableFunc(hits, func(a, b hit) int { return cmp.Or(a.at.Line-b.at.Line, a.at.Col-b.at.Col) })
	}
	show := func() {
		if cur < 0 || cur >= len(hits) {
			c.scr.ClearSelection()
			return
		}
		if h := hits[cur]; h.view >= 0 { // open the view, then go to its first match that was hidden
			c.toggleView(h.view)
			c.vmu.Lock()
			v := c.views[h.view]
			c.vmu.Unlock()
			search()
			cur = slices.IndexFunc(hits, func(x hit) bool { return x.view < 0 && wasHidden(v, x.at.Line) })
			if cur < 0 {
				cur = len(hits) - 1
			}
		}
		h := hits[cur]
		c.scr.Reveal(h.at.Line)
		c.scr.Select(h.at, term.Pos{Line: h.at.Line, Col: h.at.Col + len([]rune(q.Text())) - 1})
	}
	draw := func() {
		w := c.o.Width()
		v, col := q.View(w)
		n := "type to search"
		switch {
		case q.Text() != "" && len(hits) == 0:
			n = "no matches"
		case len(hits) > 0:
			n = fmt.Sprintf("%d of %d", cur+1, len(hits))
		}
		c.scr.Bottom([]string{c.scr.Style(term.Plain, v), c.pieces(w, piece{term.Cyan, n}, piece{term.Dim, "Enter/↑ older · ↓ newer · Esc closes"})}, col)
	}
	defer c.inMenu(aMenu)()
	draw()
	for k := range c.keys {
		switch k.Code {
		case term.Esc, term.CtrlC:
			return
		case term.Enter, term.Up, term.CtrlF:
			if len(hits) > 0 {
				cur = (cur - 1 + len(hits)) % len(hits)
				show()
			}
		case term.Down:
			if len(hits) > 0 {
				cur = (cur + 1) % len(hits)
				show()
			}
		case term.WheelUp, term.WheelDn, term.PageUp, term.PageDn:
			c.scroll(k.Code)
		case term.Resize, term.Click, term.RClick, term.DragMove, term.DragEnd, term.Tab:
		default:
			q.Handle(k)
			search()
			cur = len(hits) - 1
			show()
		}
		draw()
	}
}

// wasHidden: line (in view v, now open) didn't show while v was closed: a command line past the first, or
// output past the first viewHeadLines.
func wasHidden(v toolView, line int) bool {
	first := v.start + max(len(v.cmd), 1) // the first output line, under the header and the command's other lines
	return line > v.start && line < v.start+v.span && (line < first || line >= first+viewHeadLines)
}
