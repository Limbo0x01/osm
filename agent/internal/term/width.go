package term

import "unicode"

// wide: East Asian wide/fullwidth blocks and emoji, two columns each.
var wide = [][2]rune{{0x1100, 0x115F}, {0x231A, 0x231A}, {0x23F3, 0x23F3}, {0x26A1, 0x26A1},
	{0x2705, 0x2705}, {0x274C, 0x274C}, {0x2B50, 0x2B50},
	{0x2E80, 0x303E}, {0x3041, 0x33FF}, {0x3400, 0x4DBF}, {0x4E00, 0x9FFF},
	{0xA000, 0xA4CF}, {0xAC00, 0xD7A3}, {0xF900, 0xFAFF}, {0xFE30, 0xFE4F}, {0xFF00, 0xFF60}, {0xFFE0, 0xFFE6},
	{0x1F300, 0x1F64F}, {0x1F680, 0x1F6FF}, {0x1F900, 0x1F9FF}, {0x1FA70, 0x1FAFF}, {0x20000, 0x3FFFD}}

// RuneWidth is how many columns a terminal gives r: 0 for combining marks and format characters (accents, ZWJ,
// variation selectors), 2 for wide characters and emoji, else 1.
// shortcut: a fixed table, not the full Unicode width data; ambiguous-width symbols count as 1.
func RuneWidth(r rune) int {
	if unicode.In(r, unicode.Mn, unicode.Me, unicode.Cf) {
		return 0
	}
	for _, w := range wide {
		if r >= w[0] && r <= w[1] {
			return 2
		}
	}
	return 1
}

func StrWidth(s string) int {
	n := 0
	for _, r := range s {
		n += RuneWidth(r)
	}
	return n
}

// Cut fits s in w columns, ending with "…" when it had to shorten it (one column kept free, as at a line's end).
func Cut(s string, w int) string {
	if StrWidth(s) <= w-1 {
		return s
	}
	out, n := []rune{}, 0
	for _, r := range s {
		if n+RuneWidth(r) > w-2 {
			break
		}
		out, n = append(out, r), n+RuneWidth(r)
	}
	return string(out) + "…"
}
