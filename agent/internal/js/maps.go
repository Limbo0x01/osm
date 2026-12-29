package js

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
)

var (
	mapRE    = regexp.MustCompile(`[#@]\s*sourceMappingURL=(\S+)`)
	notOwnRE = regexp.MustCompile(`(?:^|/)node_modules/|^webpack/|^\(webpack\)|^vite/|^\x00`)
	schemeRE = regexp.MustCompile(`^[a-z][a-z-]*://[^/]*/`)
)

// MapURL: where a script says its source map is; "" when it doesn't.
func MapURL(code string) string {
	m := mapRE.FindAllStringSubmatch(code[max(0, len(code)-(8<<20)):], -1)
	if len(m) == 0 {
		return ""
	}
	return strings.TrimSuffix(m[len(m)-1][1], "*/")
}

// Inline: the map in a data: address; nil for another address.
func Inline(u string) []byte {
	head, data, ok := strings.Cut(u, ",")
	if !ok || !strings.HasPrefix(head, "data:") {
		return nil
	}
	if strings.HasSuffix(head, ";base64") {
		b, _ := base64.StdEncoding.DecodeString(data)
		return b
	}
	s, _ := url.PathUnescape(data)
	return []byte(s)
}

// Sources: the app's own files as they were written, by a name that stays inside a folder; libraries are left out. nil
// when b is no source map, or one without the code.
func Sources(b []byte) map[string]string {
	if bytes.HasPrefix(b, []byte(")]}")) { // against being read as a script
		_, b, _ = bytes.Cut(b, []byte("\n"))
	}
	type part struct {
		Sources, SourcesContent []string
		Sections                []struct{ Map json.RawMessage }
	}
	var m part
	if json.Unmarshal(b, &m) != nil {
		return nil
	}
	var out map[string]string
	put := func(n, code string) {
		if out == nil {
			out = map[string]string{}
		}
		if len(code) > len(out[n]) { // App.vue?1234 is one of several parts
			out[n] = code
		}
	}
	for i, n := range m.Sources {
		n, _, _ = strings.Cut(strings.TrimPrefix(schemeRE.ReplaceAllString(n, ""), "./"), "?")
		if n = path.Clean("/" + n)[1:]; n != "" && i < len(m.SourcesContent) && m.SourcesContent[i] != "" && !notOwnRE.MatchString(n) {
			put(n, m.SourcesContent[i])
		}
	}
	for _, s := range m.Sections {
		for n, code := range Sources(s.Map) {
			put(n, code)
		}
	}
	return out
}

var (
	pieceRE  = regexp.MustCompile("[\"'`]((?:https?:)?\\.{0,2}/{0,2}[\\w./@~-]+\\.m?js)[\"'`]")
	chunkRE  = regexp.MustCompile(`(?:"([^"]{0,80})"\s*\+\s*)?(?:\(\{([^{}]*)\}\[\w+\]\s*\|\|\s*\w+\)|\w+)\s*\+\s*"([^"]{0,5})"\s*\+\s*\{([^{}]+)\}\[\w+\]\s*\+\s*"([^"]{0,30}\.js)"`)
	pairRE   = regexp.MustCompile(`["']?([\w-]+)["']?\s*:\s*["']([\w.~-]+)["']`)
	publicRE = regexp.MustCompile(`\b\w\.p\s*=\s*"((?:https?:/)?/[^"]*)"`)
)

// Late: the scripts this one loads when it needs them, as addresses; also those webpack puts together from numbers.
func Late(code string) (out []string) {
	add := func(u string) {
		if !slices.Contains(out, u) {
			out = append(out, u)
		}
	}
	for _, m := range pieceRE.FindAllStringSubmatch(code, -1) {
		if !strings.HasPrefix(m[1], ".") || strings.HasPrefix(strings.TrimLeft(m[1], "."), "/") { // ".chunk.js" is an ending
			add(m[1])
		}
	}
	base := ""
	if m := publicRE.FindStringSubmatch(code); m != nil {
		base = m[1]
	}
	for _, m := range chunkRE.FindAllStringSubmatch(code, -1) {
		names := map[string]string{}
		for _, p := range pairRE.FindAllStringSubmatch(m[2], -1) {
			names[p[1]] = p[2]
		}
		for _, p := range pairRE.FindAllStringSubmatch(m[4], -1) {
			n := p[1]
			if names[n] != "" {
				n = names[n]
			}
			add(base + m[1] + n + m[3] + p[2] + m[5])
		}
	}
	return out
}

// breaks: where Lines starts a new line within one that is too long to read, after a statement.
func breaks(code string) (at []int) {
	start, first, last := 0, 0, -1 // of the new line; of the line as it was, and its end
	for i := 0; i < len(code); i++ {
		if i > last { // the next line, or a string went over the end of this one
			first = max(first, strings.LastIndexByte(code[first:i], '\n')+1+first)
			if last = i + strings.IndexByte(code[i:], '\n'); last < i {
				last = len(code)
			}
			start = max(start, first)
		}
		switch c := code[i]; c {
		case '"', '\'', '`':
			i = quoted(code, i)
		case '/':
			i = pattern(code, i)
		case ';', '}', ',':
			if n := i - start; last-first > longLine && (n > 400 || n > 100 && c == ';') && i+1 < last {
				start = i + 1
				at = append(at, start)
			}
		}
	}
	return at
}

// pattern: where the pattern or comment that starts at i ends; i itself when it is a division.
func pattern(s string, i int) int {
	if strings.HasPrefix(s[i:], "/*") {
		if n := strings.Index(s[i+2:], "*/"); n >= 0 {
			return i + n + 3
		}
		return i
	}
	if before := strings.TrimRight(s[max(0, i-12):i], " "); before != "" && !strings.ContainsAny(before[len(before)-1:], "(,=:[!&|?{};+\n") && !strings.HasSuffix(before, "return") {
		return i
	}
	set := false // in [...] a slash is no end
	for j := i + 1; j < len(s) && s[j] != '\n'; j++ {
		switch s[j] {
		case '\\':
			j++
		case '[':
			set = true
		case ']':
			set = false
		case '/':
			if !set {
				return j
			}
		}
	}
	return i
}

// Lines is built code with its long lines broken, so that it can be read and searched line by line. What Read says about places fits it.
func Lines(code string) string {
	var b strings.Builder
	from := 0
	for _, i := range breaks(code) {
		b.WriteString(code[from:i] + "\n")
		from = i
	}
	return b.String() + code[from:]
}

const longLine = 1000 // characters
