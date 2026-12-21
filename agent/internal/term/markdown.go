package term

import (
	"regexp"
	"slices"
	"strings"
)

var (
	headRE   = regexp.MustCompile(`^#{1,6}\s+(.*)$`)
	bulletRE = regexp.MustCompile(`^(\s*)[-*+]\s+(.*)$`)
	numRE    = regexp.MustCompile(`^(\s*\d+[.)])\s+(.*)$`)
	ruleRE   = regexp.MustCompile(`^(-{3,}|\*{3,}|_{3,})$`)
)

type cell struct {
	r  rune
	st Style
}

// Markdown renders a model's answer for the terminal: **bold**, `code`, # headings, - bullets, > quotes, ```
// blocks (colored by their language tag, see Highlighter) and --- rules, word-wrapped to width. Every piece
// goes through Style, so it is cleaned.
// shortcut: no italics (underscores in identifiers), nested lists only by their indent, tables as written.
func (s *Screen) Markdown(text string, width int) []string {
	var out []string
	code := false
	var hl *Highlighter // the open block's language; nil: unknown or none
	for _, l := range strings.Split(strings.TrimRight(text, "\n"), "\n") {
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
			out = append(out, s.join(inline(l, Plain)))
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

// inline splits a line into styled runes: **bold** and `code`, each only when its closing mark is on the line.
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
	room := max(width-pw, 10)
	w := func(cs []cell) int {
		n := 0
		for _, c := range cs {
			n += RuneWidth(c.r)
		}
		return n
	}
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
	lines = append(lines, cur)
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
