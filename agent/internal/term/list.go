package term

import (
	"fmt"
	"strings"
)

// Item is one entry of a List. Off items are shown but can't be picked (an offline provider's models).
type Item struct {
	Group, Label, Detail, Value string
	Off                         bool
	Box                         *Box // in a grid
	Now                         bool // the one in use: ticked, and where the highlight starts
}

// List is a pick-one list with a type-to-filter line: the /models picker and the slash-command suggestions.
type List struct {
	Title  string
	Items  []Item
	Filter Line
	Note   string                            // Menu: a line under the title
	Foot   func() string                     // Menu: a line under the items
	Hint   string                            // Menu: what the extra keys do
	On     func(k Key) (handled, enter bool) // extra keys, asked first; enter: pick the highlighted item
	sel    int
	grid   grid
}

// Start puts the highlight on the item in use, else on the first that can be picked.
func (l *List) Start() {
	first := -1
	for i, it := range l.Visible() {
		if it.Now {
			l.sel = i
			return
		}
		if first < 0 && !it.Off {
			first = i
		}
	}
	l.sel = max(0, first)
}

// move steps the highlight to the next item in direction d that can be picked; none: it stays.
func (l *List) move(d int) {
	vis := l.Visible()
	for i := l.sel + d; i >= 0 && i < len(vis); i += d {
		if !vis[i].Off {
			l.sel = i
			return
		}
	}
}

// Visible: the items whose group or label contains the filter text (case ignored).
func (l *List) Visible() []Item {
	f := strings.ToLower(l.Filter.Text())
	var out []Item
	for _, it := range l.Items {
		if strings.Contains(strings.ToLower(it.Group+" "+it.Label), f) {
			out = append(out, it)
		}
	}
	return out
}

// Selected is the highlighted visible item, nil if none.
func (l *List) Selected() *Item {
	vis := l.Visible()
	if len(vis) == 0 {
		return nil
	}
	l.sel = min(max(l.sel, 0), len(vis)-1)
	it := vis[l.sel]
	return &it
}

// Handle applies one key: Up/Down move, Enter picks (not an Off item), Esc or Ctrl-C closes with no pick, other
// keys edit the filter.
func (l *List) Handle(k Key) (done bool, pick *Item) {
	if l.On != nil {
		handled, enter := l.On(k)
		if handled && !enter {
			return false, nil
		}
		if enter {
			k = Key{Code: Enter}
		}
	}
	if l.Boxed() {
		return l.handleBoxes(k)
	}
	switch k.Code {
	case Up:
		l.move(-1)
	case Down:
		l.move(1)
	case Esc, CtrlC:
		return true, nil
	case Enter:
		if it := l.Selected(); it != nil && !it.Off {
			return true, it
		}
	default:
		if n := int(k.Rune - '0'); k.Code == Rune && n >= 1 && n <= 9 && l.Filter.Text() == "" {
			for _, it := range l.Items {
				if !it.Off {
					if n--; n == 0 {
						return true, &it
					}
				}
			}
		}
		before := l.Filter.Text()
		l.Filter.Handle(k)
		if l.Filter.Text() != before {
			l.Start()
		}
	}
	return false, nil
}

// Lines renders the list in at most rows lines for a width-column terminal: the title with the filter, then the
// visible items under their group headers, "› " on the selection, scrolled to keep it in view. Item text may come
// from a server (model ids), so it is cleaned.
func (l *List) Lines(width, rows int) []string {
	vis := l.Visible()
	sel := l.Selected()
	head := l.Title + "  filter: " + l.Filter.Text()
	if l.Filter.Text() == "" {
		head = l.Title + "  (type to filter, ↑↓ Enter, Esc)"
	}
	var body []string
	selRow, group := 0, "\x00"
	for i, it := range vis {
		if it.Group != group {
			group = it.Group
			if group != "" {
				body = append(body, group)
			}
		}
		mark := "  "
		if sel != nil && i == l.sel {
			mark, selRow = "› ", len(body)
		}
		s := "  " + mark + it.Label
		if it.Detail != "" {
			s += "  " + it.Detail
		}
		body = append(body, s)
	}
	if len(vis) == 0 {
		body = []string{"  (no match)"}
	}
	n := max(1, rows-1)
	off := 0
	if selRow >= n {
		off = selRow - n + 1
	}
	out := []string{head}
	out = append(out, body[off:min(len(body), off+n)]...)
	for i, s := range out {
		out[i] = Cut(Clean(s), width)
	}
	return out
}

// Menu draws the list as a full picker: title, note, numbered items in columns under their group headers with the
// highlighted row colored, at most rows of them, then the foot. A digit picks its item while the filter is empty.
func (l *List) Menu(width, rows int, style func(Style, string) string) []string {
	vis, sel := l.Visible(), l.Selected()
	labels := 0
	for _, it := range vis {
		labels = max(labels, StrWidth(Clean(it.Label)))
	}
	labels = min(labels, max(10, width/2))
	type line struct {
		st Style
		s  string
	}
	var body []line
	selRow, group, n := 0, "", 0
	for i, it := range vis {
		if it.Group != group {
			group = it.Group
			body = append(body, line{Dim, "  " + group})
		}
		mark, num, st, tick := "  ", "    ", Plain, "  "
		if it.Off {
			st = Dim
		} else {
			n++
			num = fmt.Sprintf("%-4s", fmt.Sprintf("%d.", n))
		}
		if it.Now {
			tick = " ✔"
		}
		if sel != nil && i == l.sel && !it.Off {
			mark, st, selRow = "❯ ", Cyan, len(body)
		}
		label := Cut(Clean(it.Label), labels+1)
		body = append(body, line{st, "  " + mark + num + label + tick + strings.Repeat(" ", labels-StrWidth(label)) + "  " + it.Detail})
	}
	if len(vis) == 0 {
		body = []line{{Dim, "    (no match)"}}
	}
	rows = max(1, rows)
	off := max(0, min(selRow-rows/2, len(body)-rows))
	out := []string{style(Bold, Cut("  "+l.Title, width))}
	if l.Note != "" {
		out = append(out, style(Dim, Cut("  "+l.Note, width)))
	}
	if f := l.Filter.Text(); f != "" {
		out = append(out, style(Yellow, Cut("  filter: "+Clean(f), width)))
	}
	out = append(out, "")
	for _, b := range body[off:min(len(body), off+rows)] {
		out = append(out, style(b.st, Cut(Clean(b.s), width)))
	}
	if len(body) > rows {
		out = append(out, style(Dim, Cut(fmt.Sprintf("    %d in all, ↑/↓ for more", len(vis)), width)))
	}
	out = append(out, "")
	if l.Foot != nil {
		out = append(out, style(Plain, Cut("  "+l.Foot(), width)))
	}
	hint := "↑/↓ to move · Enter or 1-9 to pick · Esc to cancel"
	if l.Hint != "" {
		hint = "↑/↓ to move · Enter or 1-9 to pick · " + l.Hint + " · Esc to cancel"
	}
	return append(out, style(Dim, Cut("  "+hint, width)))
}

// cut keeps s within width-1 columns (one rune = one column).
