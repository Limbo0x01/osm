package term

import "strings"

// Line is a one-line editor. History holds earlier submissions (Up/Down); Mask hides the text (API keys).
type Line struct {
	Prompt  string
	Mask    bool
	History []string
	buf     []rune
	pos     int
	back    int    // how far Up has gone back in History; 0 = the line being typed
	draft   []rune // the line being typed, kept while browsing History
}

func (l *Line) Text() string { return string(l.buf) }

func (l *Line) Set(s string) { l.buf, l.back = []rune(s), 0; l.pos = len(l.buf) }

func (l *Line) insert(rs []rune) {
	l.buf = append(l.buf[:l.pos], append(rs, l.buf[l.pos:]...)...)
	l.pos += len(rs)
}

// Handle applies one key. submit: Enter was pressed (the text joins History unless masked or blank).
func (l *Line) Handle(k Key) (submit bool) {
	switch k.Code {
	case Rune:
		l.insert([]rune{k.Rune})
	case Paste:
		l.insert([]rune(k.Text))
	case Newline:
		l.insert([]rune{'\n'})
	case Backspace:
		if l.pos > 0 {
			l.buf = append(l.buf[:l.pos-1], l.buf[l.pos:]...)
			l.pos--
		}
	case Delete:
		if l.pos < len(l.buf) {
			l.buf = append(l.buf[:l.pos], l.buf[l.pos+1:]...)
		}
	case Left:
		l.pos = max(0, l.pos-1)
	case Right:
		l.pos = min(len(l.buf), l.pos+1)
	case Home, CtrlA:
		l.pos = 0
	case End, CtrlE:
		l.pos = len(l.buf)
	case CtrlU:
		l.buf, l.pos = nil, 0
	case CtrlW:
		i := l.pos
		for i > 0 && l.buf[i-1] == ' ' {
			i--
		}
		for i > 0 && l.buf[i-1] != ' ' {
			i--
		}
		l.buf, l.pos = append(l.buf[:i], l.buf[l.pos:]...), i
	case Up:
		if l.back < len(l.History) {
			if l.back == 0 {
				l.draft = l.buf
			}
			l.back++
			l.buf = []rune(l.History[len(l.History)-l.back])
			l.pos = len(l.buf)
		}
	case Down:
		if l.back > 0 {
			l.back--
			if l.back == 0 {
				l.buf = l.draft
			} else {
				l.buf = []rune(l.History[len(l.History)-l.back])
			}
			l.pos = len(l.buf)
		}
	case Enter:
		if !l.Mask && l.pos > 0 && l.buf[l.pos-1] == '\\' { // "\" then Enter: a line break, as in a shell
			l.buf[l.pos-1] = '\n'
			return false
		}
		t := l.Text()
		if !l.Mask && strings.TrimSpace(t) != "" && (len(l.History) == 0 || l.History[len(l.History)-1] != t) {
			l.History = append(l.History, t)
		}
		l.back = 0
		return true
	}
	return false
}

// View renders prompt + text for a width-column terminal: newlines as ↵, masked text as •, scrolled sideways so
// the cursor stays on screen. cursor is the cursor's column.
// shortcut: one rune = one column (wide CJK/emoji push the line over); add a width table if that bites.
func (l *Line) View(width int) (s string, cursor int) {
	d := []rune(l.Prompt)
	for _, r := range l.buf {
		switch {
		case l.Mask:
			r = '•'
		case r == '\n':
			r = '↵'
		case r == '\t':
			r = ' '
		}
		d = append(d, r)
	}
	d = []rune(Clean(string(d))) // pasted text may hold escape sequences
	w := max(1, width-1)
	start, col := 0, StrWidth(string(d[:len([]rune(l.Prompt))+l.pos])) // the cursor's column
	for col >= w {                                                     // scroll right until the cursor fits
		col -= RuneWidth(d[start])
		start++
	}
	end, used := start, 0
	for end < len(d) && used+RuneWidth(d[end]) <= w {
		used += RuneWidth(d[end])
		end++
	}
	return string(d[start:end]), col
}
