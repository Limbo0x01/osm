package term

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
)

var (
	headRE   = regexp.MustCompile(`^#{1,6}\s+(.*)$`)
	bulletRE = regexp.MustCompile(`^(\s*)[-*+]\s+(.*)$`)
	numRE    = regexp.MustCompile(`^(\s*\d+[.)])\s+(.*)$`)
	ruleRE   = regexp.MustCompile(`^(-{3,}|\*{3,}|_{3,})$`)
	sepRE    = regexp.MustCompile(`^:?-+:?$`) // a table's header rule cell: ---, :--, --:
)

type cell struct {
	r  rune
	st Style
}

// Markdown renders a model's answer for the terminal: **bold**, `code`, # headings, - bullets, > quotes, ```
// blocks (colored by their language tag, see Highlighter), | tables | (drawn as boxes) and --- rules,
// word-wrapped to width. Every piece goes through Style, so it is cleaned.
// shortcut: no _italics_ (underscores in identifiers), nested lists only by their indent, tables as written.
func (s *Screen) Markdown(text string, width int) []string {
	var out []string
	code := false
	var hl *Highlighter // the open block's language; nil: unknown or none
	ls := strings.Split(strings.TrimRight(text, "\n"), "\n")
	for i := 0; i < len(ls); i++ {
		l := ls[i]
		t := strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(t, "```"):
			code, hl = !code, nil
			if tag := strings.Fields(strings.TrimLeft(t, "`")); code && len(tag) > 0 {
				hl = NewHighlighter(tag[0])
			}
		case code && hl != nil:
			out = append(out, "  "+s.Code(hl, l, 0)) // as written, not wrapped: commands stay copyable
		case code:
			out = append(out, s.Style(Cyan, "  "+l))
		case ruleRE.MatchString(t):
			out = append(out, s.Style(Dim, strings.Repeat("─", min(width, 40))))
		case strings.HasPrefix(t, "|"):
			j := i
			for j < len(ls) && strings.HasPrefix(strings.TrimSpace(ls[j]), "|") {
				j++
			}
			out = append(out, s.table(ls[i:j], width)...)
			i = j - 1
		case headRE.MatchString(t):
			out = append(out, s.wrap("", inline(headRE.FindStringSubmatch(t)[1], Bold), width)...)
		case bulletRE.MatchString(l):
			m := bulletRE.FindStringSubmatch(l)
			out = append(out, s.wrap(m[1]+"• ", inline(m[2], Plain), width)...)
		case numRE.MatchString(l):
			m := numRE.FindStringSubmatch(l)
			out = append(out, s.wrap(m[1]+" ", inline(m[2], Plain), width)...)
		case strings.HasPrefix(t, ">"):
			out = append(out, s.wrap("│ ", inline(strings.TrimSpace(t[1:]), Dim), width)...)
		default:
			out = append(out, s.wrap("", inline(l, Plain), width)...)
		}
	}
	return out
}

// starRE: *emphasis*, its marks at the ends of words: *.acme.test and 2*3*4 keep their stars.
var starRE = regexp.MustCompile(`^\*([\pL\pN](?:[^*` + "`" + `]*[\pL\pN])?)\*(?:[^\pL\pN*]|$)`)

// inline splits a line into styled runes: **bold**, *italic* and `code`, each only when its closing mark is on the line.
func inline(l string, base Style) []cell {
	var cs []cell
	rs := []rune(l)
	bold := false
	for i := 0; i < len(rs); i++ {
		switch {
		case rs[i] == '`':
			if j := slices.Index(rs[i+1:], '`'); j >= 0 {
				for _, r := range rs[i+1 : i+1+j] {
					cs = append(cs, cell{r, Cyan})
				}
				i += j + 1
				continue
			}
		case rs[i] == '*' && i+1 < len(rs) && rs[i+1] == '*':
			if bold || strings.Contains(string(rs[i+2:]), "**") && !strings.HasPrefix(string(rs[i+2:]), " ") {
				bold = !bold
				i++
				continue
			}
		case rs[i] == '*' && (i == 0 || !unicode.IsLetter(rs[i-1]) && !unicode.IsDigit(rs[i-1])):
			if m := starRE.FindStringSubmatch(string(rs[i:])); m != nil {
				for _, r := range m[1] {
					cs = append(cs, cell{r, Italic})
				}
				i += len([]rune(m[1])) + 1
				continue
			}
		}
		st := base
		if bold {
			st = Bold
		}
		cs = append(cs, cell{rs[i], st})
	}
	return cs
}

// wrap breaks cells at spaces to fit width; prefix starts the first line, spaces of its width the rest.
func (s *Screen) wrap(prefix string, cs []cell, width int) []string {
	pw := StrWidth(prefix)
	lines := fold(cs, max(width-pw, 10))
	out := make([]string, len(lines))
	for i, l := range lines {
		lead := strings.Repeat(" ", pw)
		if i == 0 {
			lead = prefix
		}
		out[i] = s.Style(Plain, lead) + s.join(l)
	}
	return out
}

// fold breaks cells at spaces into lines of at most room columns, at least one line.
func fold(cs []cell, room int) [][]cell {
	w := cellsWidth
	var lines [][]cell
	var cur []cell
	for len(cs) > 0 {
		n := 0 // next word, with the spaces before it
		for n < len(cs) && cs[n].r == ' ' {
			n++
		}
		for n < len(cs) && cs[n].r != ' ' {
			n++
		}
		word := cs[:n]
		cs = cs[n:]
		if w(cur)+w(word) <= room {
			cur = append(cur, word...)
			continue
		}
		if len(cur) > 0 {
			lines, cur = append(lines, cur), nil
		}
		for len(word) > 0 && word[0].r == ' ' { // a wrapped line doesn't start with the break's spaces
			word = word[1:]
		}
		for w(word) > room { // a word longer than the line is cut
			k, n := 0, 0
			for n+RuneWidth(word[k].r) <= room {
				n += RuneWidth(word[k].r)
				k++
			}
			lines, word = append(lines, word[:k]), word[k:]
		}
		cur = append(cur, word...)
	}
	return append(lines, cur)
}

func (s *Screen) join(cs []cell) string {
	var b strings.Builder
	for i := 0; i < len(cs); {
		j := i
		for j < len(cs) && cs[j].st == cs[i].st {
			j++
		}
		run := make([]rune, j-i)
		for k := range run {
			run[k] = cs[i+k].r
		}
		b.WriteString(s.Style(cs[i].st, string(run)))
		i = j
	}
	return b.String()
}

// table draws markdown table rows as a box, each column as wide as its widest cell, the header (the rows above
// the |---| rule) bold. Too wide for the screen, the widest columns give way and their cells wrap; with no room for
// that either, the rows are shown as written.
func (s *Screen) table(rows []string, width int) []string {
	var grid [][][]cell
	head := 0
	for _, r := range rows {
		parts := strings.Split(strings.Trim(strings.TrimSpace(r), "|"), "|")
		if rule := len(parts) > 0 && head == 0 && len(grid) > 0; rule {
			for _, p := range parts {
				rule = rule && sepRE.MatchString(strings.TrimSpace(p))
			}
			if rule {
				head = len(grid)
				continue
			}
		}
		var row [][]cell
		for _, p := range parts {
			row = append(row, inline(strings.TrimSpace(p), Plain))
		}
		grid = append(grid, row)
	}
	var widths []int
	for _, row := range grid {
		for c, cs := range row {
			if c == len(widths) {
				widths = append(widths, 0)
			}
			widths[c] = max(widths[c], cellsWidth(cs))
		}
	}
	total := 1
	for _, w := range widths {
		total += w + 3
	}
	wraps := total > width
	for total > width && slices.Max(widths) > 10 {
		widths[slices.Index(widths, slices.Max(widths))]--
		total--
	}
	if total > width || len(widths) == 0 {
		var out []string
		for _, r := range rows {
			out = append(out, s.join(inline(r, Plain)))
		}
		return out
	}
	rule := func(l, m, r string) string {
		parts := make([]string, len(widths))
		for c, w := range widths {
			parts[c] = strings.Repeat("─", w+2)
		}
		return s.Style(Dim, l+strings.Join(parts, m)+r)
	}
	out := []string{rule("┌", "┬", "┐")}
	for k, row := range grid {
		if k == head && head > 0 || wraps && k > 0 { // wrapped rows need a line between them
			out = append(out, rule("├", "┼", "┤"))
		}
		cols, high := make([][][]cell, len(widths)), 1
		for c, w := range widths {
			var cs []cell
			if c < len(row) {
				cs = row[c]
			}
			if k < head { // the header: bold, keeping code cells cyan
				for i := range cs {
					if cs[i].st == Plain {
						cs[i].st = Bold
					}
				}
			}
			cols[c] = fold(cs, max(w, 2)) // 2: a wide rune fits
			high = max(high, len(cols[c]))
		}
		for i := range high {
			line := s.Style(Dim, "│")
			for c, w := range widths {
				var cs []cell
				if i < len(cols[c]) {
					cs = cols[c][i]
				}
				line += " " + s.join(cs) + strings.Repeat(" ", max(0, w-cellsWidth(cs))) + " " + s.Style(Dim, "│")
			}
			out = append(out, line)
		}
	}
	return append(out, rule("└", "┴", "┘"))
}

func cellsWidth(cs []cell) int {
	n := 0
	for _, c := range cs {
		n += RuneWidth(c.r)
	}
	return n
}

// TableEnd: where a table still being written starts at the end of text (len(text) if it doesn't end in one).
// A streamed reply holds the table back until it is complete: its column widths depend on its last row.
func TableEnd(text string) int {
	lines := strings.Split(text, "\n")
	k := len(lines)
	for k > 0 && strings.HasPrefix(strings.TrimSpace(lines[k-1]), "|") {
		k--
	}
	at := 0 // where line k starts
	for _, l := range lines[:k] {
		at += len(l) + 1
	}
	return min(at, len(text))
}
