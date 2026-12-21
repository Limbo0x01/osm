// Package term is osm's in-house terminal UI (standard library, Linux): raw mode, key decoding, a line editor,
// a list picker and an inline screen that keeps the input block under the scrolling output.
package term

import "strings"

// Clean makes untrusted text (model replies, tool output) safe to print: control characters other than newline
// and tab, C1 controls included, become '?', so the text can't send terminal escapes (OSC 52 clipboard writes, ...).
// A CRLF line end (HTTP headers, Windows files) is a newline, and a CR ending the text (a line split off CRLF
// text) is dropped; a CR inside a line, which could overwrite what came before it, still becomes '?'.
func Clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r != '\n' && r != '\t' && (r < 0x20 || r == 0x7f || r >= 0x80 && r < 0xa0) {
			return '?'
		}
		return r
	}, strings.ReplaceAll(strings.TrimSuffix(s, "\r"), "\r\n", "\n"))
}
