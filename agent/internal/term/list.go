package term

import "strings"

// Item is one entry of a List. Off items are shown but can't be picked (an offline provider's models).
type Item struct {
	Group, Label, Detail, Value string
	Off                         bool
}

// List is a pick-one list with a type-to-filter line: the /models picker and the slash-command suggestions.
type List struct {
	Title  string
	Items  []Item
	Filter Line
	sel    int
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
	switch k.Code {
	case Up:
		l.sel = max(0, l.sel-1)
	case Down:
		l.sel = min(len(l.Visible())-1, l.sel+1)
	case Esc, CtrlC:
		return true, nil
	case Enter:
		if it := l.Selected(); it != nil && !it.Off {
			return true, it
		}
	default:
		before := l.Filter.Text()
		l.Filter.Handle(k)
		if l.Filter.Text() != before {
			l.sel = 0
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
		out[i] = cut(Clean(s), width)
	}
	return out
}

// cut keeps s within width-1 columns (one rune = one column).
func cut(s string, width int) string {
	if r := []rune(s); len(r) > width-1 {
		return string(r[:max(0, width-2)]) + "…"
	}
	return s
}
