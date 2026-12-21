package main

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
)

// fileView: what an edit or write shows. The model sees only "edited x" / "wrote x"; the screen shows the change:
// an edit as a diff of its old and new text (+ green, - red, unchanged lines gray), a write as the file's
// numbered lines colored by its extension. ok=false: the call failed or didn't run, its output says why.
func fileView(tool, args, out string) (input string, lines []string, lang string, ok bool) {
	var a struct{ Path, Old, New, Content string }
	if json.Unmarshal([]byte(args), &a) != nil {
		return "", nil, "", false
	}
	switch {
	case tool == "edit" && strings.HasPrefix(out, "edited "):
		lines = lineDiff(a.Old, a.New)
		plus, minus := 0, 0
		for _, l := range lines {
			plus += map[bool]int{true: 1}[strings.HasPrefix(l, "+")]
			minus += map[bool]int{true: 1}[strings.HasPrefix(l, "-")]
		}
		return fmt.Sprintf("%s  +%d -%d", a.Path, plus, minus), lines, "diff", true
	case tool == "write" && strings.HasPrefix(out, "wrote "):
		for i, l := range strings.Split(strings.TrimSuffix(a.Content, "\n"), "\n") {
			lines = append(lines, fmt.Sprintf("%d\t%s", i+1, l))
		}
		return fmt.Sprintf("%s (%d lines)", a.Path, len(lines)), lines, filepath.Ext(a.Path), true
	}
	return "", nil, "", false
}

// lineDiff: old → new line by line, "- " removed, "+ " added, "  " unchanged (a longest common subsequence;
// a huge edit is shown as all of old, then all of new).
func lineDiff(old, new string) []string {
	a, b := strings.Split(old, "\n"), strings.Split(new, "\n")
	var out []string
	if len(a)*len(b) > 250_000 {
		for _, l := range a {
			out = append(out, "- "+l)
		}
		for _, l := range b {
			out = append(out, "+ "+l)
		}
		return out
	}
	lcs := make([][]int, len(a)+1) // lcs[i][j]: common lines of a[i:] and b[j:]
	for i := range lcs {
		lcs[i] = make([]int, len(b)+1)
	}
	for i := len(a) - 1; i >= 0; i-- {
		for j := len(b) - 1; j >= 0; j-- {
			if a[i] == b[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		switch {
		case i < len(a) && j < len(b) && a[i] == b[j]:
			out, i, j = append(out, "  "+a[i]), i+1, j+1
		case j == len(b) || i < len(a) && lcs[i+1][j] >= lcs[i][j+1]:
			out, i = append(out, "- "+a[i]), i+1
		default:
			out, j = append(out, "+ "+b[j]), j+1
		}
	}
	return out
}
