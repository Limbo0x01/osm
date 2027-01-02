package term

import (
	"strings"
	"unicode"
)

// Line is a one-line editor. History holds earlier submissions (Up/Down); Mask hides the text (API keys).
type Line struct {
	Prompt  string
	Mask    bool
	History []string
	buf     []rune
	pos     int
	back    int    // how far Up has gone back in History; 0 = the line being typed
	draft   []rune // the line being typed, kept while browsing History
	cut     []rune // what Ctrl+K, Ctrl+U or Ctrl+W took out last, for Ctrl+Y
	undo    []edit // the text before each change, the last 100
}

type edit struct {
	buf []rune
	pos int
}

// word: where the word before (dir -1) or after (dir 1) the cursor ends, seen from the cursor.
func (l *Line) word(dir int) int {
	i := l.pos
	at := func() rune { return l.buf[i+min(dir, 0)] }
	for i+min(dir, 0) >= 0 && i+min(dir, 0) < len(l.buf) && unicode.IsSpace(at()) {
		i += dir
	}
	for i+min(dir, 0) >= 0 && i+min(dir, 0) < len(l.buf) && !unicode.IsSpace(at()) {
		i += dir
	}
	return i
}

// take cuts buf[from:to] and keeps it for Ctrl+Y.
func (l *Line) take(from, to int) {
	if from < to {
		l.cut = append([]rune(nil), l.buf[from:to]...)
		l.buf, l.pos = append(l.buf[:from:from], l.buf[to:]...), from
	}
}

func (l *Line) Text() string { return string(l.buf) }

func (l *Line) Set(s string) { l.buf, l.back = []rune(s), 0; l.pos = len(l.buf) }

func (l *Line) remember(before edit) {
	l.undo = append(l.undo[max(0, len(l.undo)-99):], before)
}

// Replace changes the draft as one undoable edit without touching the last cut.
func (l *Line) Replace(s string) {
	if s != l.Text() {
		l.remember(edit{l.buf, l.pos})
		l.Set(s)
	}
}

func (l *Line) insert(rs []rune) {
	l.buf = append(l.buf[:l.pos], append(rs, l.buf[l.pos:]...)...)
	l.pos += len(rs)
}

// Handle applies one key. submit: Enter was pressed (the text joins History unless masked or blank).
func (l *Line) Handle(k Key) (submit bool) {
	if k.Code == Undo {
		if n := len(l.undo); n > 0 {
			l.buf, l.pos, l.undo = l.undo[n-1].buf, l.undo[n-1].pos, l.undo[:n-1]
		}
		return false
	}
	before := edit{append([]rune(nil), l.buf...), l.pos}
	defer func() {
		if !submit && string(before.buf) != string(l.buf) {
			l.remember(before)
		}
	}()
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
	case WordLeft:
		l.pos = l.word(-1)
	case WordRight:
		l.pos = l.word(1)
	case CtrlU:
		l.take(0, len(l.buf))
	case CtrlW:
		l.take(l.word(-1), l.pos)
	case CtrlK: // to the end of this line of the input, or the line break itself when the cursor is on it
		end := l.pos
		for end < len(l.buf) && l.buf[end] != '\n' {
			end++
		}
		l.take(l.pos, max(end, min(l.pos+1, len(l.buf))))
	case CtrlY:
		if !l.Mask {
			l.insert(l.cut)
		}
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

const maxRows = 10 // of a long text, the rows around the cursor are drawn

// rowBounds keeps at most maxRows logical lines on either side of the cursor.
// Wrapping can only add rows. Masked input displays even newlines as bullets.
func (l *Line) rowBounds() (start, stop int) {
	stop = len(l.buf)
	if l.Mask || stop < maxRows {
		return
	}
	for i, n := l.pos-1, 0; i >= 0; i-- {
		if l.buf[i] == '\n' {
			n++
			if n == maxRows {
				start = i + 1
				break
			}
		}
	}
	for i, n := l.pos, 0; i < len(l.buf); i++ {
		if l.buf[i] == '\n' {
			n++
			if n == maxRows {
				stop = i
				break
			}
		}
	}
	return
}

// Rows renders prompt + text over as many rows as it needs: a row breaks at a newline, or at a space (a word longer than
// the row is cut) before the last column; later rows are indented under the first. row, col: the cursor.
func (l *Line) Rows(width int) (rows []string, row, col int) {
	indent := StrWidth(l.Prompt)
	w := max(2, width-1-indent)
	start, stop := l.rowBounds()
	pos := l.pos - start
	d := make([]rune, stop-start)
	for i, r := range l.buf[start:stop] {
		if c := []rune(Clean(string(r))); l.Mask {
			r = '•'
		} else if r == '\t' {
			r = ' '
		} else if r != '\n' && (len(c) != 1 || unicode.IsControl(r)) { // pasted text may hold escape sequences
			r = '·'
		}
		d[i] = r
	}
	pad := strings.Repeat(" ", indent)
	lead := pad
	if start == 0 {
		lead = l.Prompt
	}
	for i := 0; ; {
		end, used, space := i, 0, -1
		for end < len(d) && d[end] != '\n' && used+RuneWidth(d[end]) <= w {
			if used += RuneWidth(d[end]); d[end] == ' ' {
				space = end + 1
			}
			end++
		}
		wrapped := end < len(d) && d[end] != '\n'
		if wrapped && space > i {
			end = space
		}
		if pos >= i && (pos < end || pos == end && !wrapped) {
			row, col = len(rows), indent+StrWidth(string(d[i:pos]))
		}
		rows = append(rows, lead+string(d[i:end]))
		lead = pad
		if !wrapped {
			if end == len(d) {
				break
			}
			end++ // the newline
		}
		i = end
	}
	if len(rows) > maxRows {
		from := min(max(0, row-maxRows/2), len(rows)-maxRows)
		rows, row = rows[from:from+maxRows], row-from
	}
	return rows, row, col
}
