package term

import (
	"bytes"
	"fmt"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"
)

type Code int

const (
	Rune Code = iota
	Enter
	Backspace
	Delete
	Left
	Right
	Up
	Down
	Home
	End
	Tab
	Esc
	CtrlA
	CtrlB // select previous tool view
	CtrlC
	CtrlD
	CtrlE
	CtrlN // select next tool view
	CtrlO // toggle the selected tool view open/closed
	CtrlU
	CtrlW
	CtrlK     // cut to the end of the line
	CtrlY     // put back what was cut last
	CtrlR     // search the earlier inputs
	Undo      // Ctrl+_: take back the last change of the input
	CtrlG     // the input in the user's editor
	WordLeft  // Ctrl+Left, Alt+Left or Alt+B
	WordRight // Ctrl+Right, Alt+Right or Alt+F
	CtrlF     // search the conversation
	CtrlT     // toggle mouse reporting: off = the terminal's own selection (Ctrl+Shift+C/V)
	CtrlV     // paste the clipboard into the input line
	MsgUp     // Alt+Up or Ctrl+Up: to your previous message
	MsgDn     // Alt+Down or Ctrl+Down: to your next message
	FocusIn   // the terminal's window got the focus, FocusOut: it lost it (mode 1004)
	FocusOut
	LightBg // the terminal answered Open's query: its background is light (Screen.Light)
	Paste
	Newline  // Alt+Enter: a line break inside the input
	Resize   // the window changed size: nothing to apply, only a redraw
	Wish     // no key: something that the user chose elsewhere, in Text
	Start    // a Wish that needs no Enter. This and the next four come from the panel in the browser
	Run      // a whole command line, in Text
	Answer   // Rune answers question X
	Mission  // the mission Text was picked on the cards; X 1: osm starts with it from now on
	Open     // open or close the tool view on line X of the history
	Click    // left button press (SGR 1006): X, Y are 1-based terminal columns/rows
	WheelUp  // mouse wheel up: scroll the scrollback (3 lines a notch)
	WheelDn  // mouse wheel down
	PageUp   // Page Up: scroll the scrollback 10 lines
	PageDn   // Page Down
	DragMove // left button held, mouse moved (1002 motion): extend the selection to X, Y
	DragEnd  // left button released (final 'm'): selection stays highlighted
	Hover    // the mouse moved with no button held: only while Screen.Boxes is on
	RClick   // right button press: copy the selection, or paste
)

// Key is one key press; Rune for Code Rune, Text for a bracketed paste (newlines normalized to "\n"),
// X/Y for Click (1-based terminal column and row).
type Key struct {
	Code Code
	Rune rune
	Text string
	X, Y int
}

var pasteEnd = []byte("\x1b[201~")

var ss3 = map[byte]Code{'A': Up, 'B': Down, 'C': Right, 'D': Left, 'H': Home, 'F': End}

var ctrl = map[byte]Code{'\r': Enter, '\n': Enter, 0x7f: Backspace, 0x08: Backspace, '\t': Tab,
	0x01: CtrlA, 0x02: CtrlB, 0x03: CtrlC, 0x04: CtrlD, 0x05: CtrlE, 0x0e: CtrlN, 0x0f: CtrlO,
	0x15: CtrlU, 0x17: CtrlW, 0x06: CtrlF, 0x14: CtrlT, 0x16: CtrlV, 0x0b: CtrlK, 0x19: CtrlY, 0x12: CtrlR, 0x1f: Undo, 0x07: CtrlG}

// Decoder turns terminal input into keys. Escape sequences, UTF-8 runes and pastes may arrive split over several
// reads, so it carries the unfinished part over to the next Feed.
type Decoder struct {
	pend    []byte
	pasting bool
	paste   strings.Builder
}

// Feed decodes one read's bytes. A read that is exactly ESC is the Esc key (a sequence never arrives as ESC alone).
func (d *Decoder) Feed(chunk []byte) []Key {
	if len(d.pend) == 0 && !d.pasting && len(chunk) == 1 && chunk[0] == 0x1b {
		return []Key{{Code: Esc}}
	}
	buf := append(d.pend, chunk...)
	d.pend = nil
	var keys []Key
	for i := 0; i < len(buf); {
		if d.pasting {
			j := bytes.Index(buf[i:], pasteEnd)
			if j < 0 { // keep a tail that may be the start of the end marker
				k := len(buf)
				for n := len(pasteEnd) - 1; n > 0; n-- {
					if len(buf)-i >= n && bytes.HasPrefix(pasteEnd, buf[len(buf)-n:]) {
						k = len(buf) - n
						break
					}
				}
				d.paste.Write(buf[i:k])
				d.pend = append([]byte(nil), buf[k:]...)
				return keys
			}
			d.paste.Write(buf[i : i+j])
			text := strings.ReplaceAll(strings.ReplaceAll(d.paste.String(), "\r\n", "\n"), "\r", "\n")
			keys = append(keys, Key{Code: Paste, Text: text})
			d.paste.Reset()
			d.pasting = false
			i += j + len(pasteEnd)
			continue
		}
		b := buf[i]
		if b == 0x1b {
			n, k, ok := escape(buf[i:])
			if !ok { // unfinished sequence: wait for the rest
				d.pend = append([]byte(nil), buf[i:]...)
				return keys
			}
			if k.Code == Paste {
				d.pasting = true
			} else if k.Code >= 0 {
				if os.Getenv("OSM_DEBUG") != "" {
					fmt.Fprintf(os.Stderr, "key %d x=%d y=%d\n", k.Code, k.X, k.Y)
				}
				keys = append(keys, k)
			}
			i += n
			continue
		}
		if c, ok := ctrl[b]; ok {
			keys = append(keys, Key{Code: c})
			i++
			continue
		}
		if b < 0x20 {
			i++ // other control bytes mean nothing here
			continue
		}
		if !utf8.FullRune(buf[i:]) {
			d.pend = append([]byte(nil), buf[i:]...)
			return keys
		}
		r, n := utf8.DecodeRune(buf[i:])
		keys = append(keys, Key{Code: Rune, Rune: r})
		i += n
	}
	return keys
}

// escape decodes the sequence at the start of b: its length, the key (-1 = ignored), ok=false if unfinished.
func escape(b []byte) (n int, k Key, ok bool) {
	if len(b) < 2 {
		return 0, Key{}, false
	}
	switch b[1] {
	case 'O': // SS3: ESC O x
		if len(b) < 3 {
			return 0, Key{}, false
		}
		if c, known := ss3[b[2]]; known {
			return 3, Key{Code: c}, true
		}
		return 3, Key{Code: -1}, true
	case '[': // CSI: ESC [ params final
		for j := 2; j < len(b); j++ {
			if c := b[j]; c >= 0x40 && c <= 0x7e {
				return j + 1, csi(string(b[2:j]), c), true
			}
		}
		return 0, Key{}, false
	case ']': // OSC: the answer to Open's background query, ESC ] 11;rgb:R/G/B then BEL or ESC \
		const ans = "]11;"
		if k := min(len(b)-1, len(ans)); string(b[1:1+k]) != ans[:k] {
			break // not an answer: Alt+], so Esc and then the key
		}
		for j := 1 + len(ans); j < len(b); j++ {
			switch {
			case b[j] == 0x07:
				return j + 1, bgKey(string(b[1+len(ans) : j])), true
			case b[j] == 0x1b && j+1 < len(b) && b[j+1] == '\\':
				return j + 2, bgKey(string(b[1+len(ans) : j])), true
			case b[j] == 0x1b && j+1 < len(b), j > 64: // another sequence, or too long: not an answer
				return 1, Key{Code: Esc}, true
			}
		}
		return 0, Key{}, false
	}
	if b[1] == '\r' {
		return 2, Key{Code: Newline}, true
	}
	if b[1] == 'b' || b[1] == 'f' { // Alt+B, Alt+F: a word back or on, as in a shell
		return 2, Key{Code: map[byte]Code{'b': WordLeft, 'f': WordRight}[b[1]]}, true
	}
	return 1, Key{Code: Esc}, true // ESC then a plain key (Alt+key): Esc, and the key follows
}

// bgKey: LightBg when the color the terminal answered (rgb:RRRR/GGGG/BBBB, 1 to 4 hex digits each) is light.
func bgKey(p string) Key {
	parts := strings.Split(strings.TrimPrefix(p, "rgb:"), "/")
	if !strings.HasPrefix(p, "rgb:") || len(parts) != 3 {
		return Key{Code: -1}
	}
	lum := 0.0
	for i, h := range parts {
		v, err := strconv.ParseUint(h, 16, 16)
		if err != nil {
			return Key{Code: -1}
		}
		lum += []float64{0.299, 0.587, 0.114}[i] * float64(v) / float64(uint64(1)<<(4*len(h))-1)
	}
	if lum > 0.5 {
		return Key{Code: LightBg}
	}
	return Key{Code: -1}
}

func csi(params string, final byte) Key {
	switch final {
	case 'A':
		if params == "1;3" || params == "1;5" { // Alt / Ctrl held
			return Key{Code: MsgUp}
		}
		return Key{Code: Up}
	case 'B':
		if params == "1;3" || params == "1;5" {
			return Key{Code: MsgDn}
		}
		return Key{Code: Down}
	case 'C':
		if params == "1;3" || params == "1;5" {
			return Key{Code: WordRight}
		}
		return Key{Code: Right}
	case 'D':
		if params == "1;3" || params == "1;5" {
			return Key{Code: WordLeft}
		}
		return Key{Code: Left}
	case 'I':
		return Key{Code: FocusIn}
	case 'O':
		return Key{Code: FocusOut}
	case 'H':
		return Key{Code: Home}
	case 'F':
		return Key{Code: End}
	case 'M', 'm': // SGR mouse: ESC [ < b;x;y M (press/motion) / m (release)
		var b, x, y int
		if _, err := fmt.Sscanf(strings.TrimPrefix(params, "<"), "%d;%d;%d", &b, &x, &y); err == nil {
			if final == 'M' {
				switch b { // wheel buttons are exact values, checked first (64 & 3 == 0 would match the click case)
				case 64:
					return Key{Code: WheelUp}
				case 65:
					return Key{Code: WheelDn}
				}
				if b&^28 == 35 { // motion with no button; 4, 8 and 16 are Shift, Alt and Ctrl
					return Key{Code: Hover, X: x, Y: y}
				}
				if b&32 != 0 && b&3 == 0 { // motion flag + left button held
					return Key{Code: DragMove, X: x, Y: y}
				}
				if b&3 == 0 { // left button press
					return Key{Code: Click, X: x, Y: y}
				}
				if b&3 == 2 && b&32 == 0 { // right button press, not motion with it held (1 is the middle one): copy
					return Key{Code: RClick, X: x, Y: y}
				}
			} else if b&3 == 0 { // left button release
				return Key{Code: DragEnd, X: x, Y: y}
			}
		}
		return Key{Code: -1}
	case '~':
		switch params {
		case "1", "7":
			return Key{Code: Home}
		case "4", "8":
			return Key{Code: End}
		case "3":
			return Key{Code: Delete}
		case "5":
			return Key{Code: PageUp}
		case "6":
			return Key{Code: PageDn}
		case "200":
			return Key{Code: Paste}
		}
	}
	return Key{Code: -1}
}
