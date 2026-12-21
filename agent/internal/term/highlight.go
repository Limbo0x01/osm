package term

import (
	"path/filepath"
	"strings"
	"unicode"
)

// Code coloring for the chat: fenced blocks in answers, the commands osm runs, files it reads. Shell colors
// follow zsh-syntax-highlighting's defaults (command green, keywords and strings yellow, $vars cyan, comments
// gray), so a command looks the way it does at the prompt. Other languages: keywords magenta, strings yellow,
// numbers and constants cyan, calls green, keys blue, comments gray.
// shortcut: a small lexer per family, not a parser; unknown languages aren't colored (NewHighlighter is nil).

type lang struct {
	kw, consts map[string]bool
	line       []string // line-comment marks
	block      bool     // /* */ comments
	triple     bool     // python's """ and ''' strings
	quotes     string   // string quote runes; a ` string may run over lines
	vars       bool     // $name is a variable (php)
	fold       bool     // keywords in any case (sql)
}

var langs = map[string]*lang{}

func init() {
	for _, l := range []struct{ names, kw, consts, line, quotes string }{
		{"python py py3 python3", "and as assert async await break class continue def del elif else except finally for from global if import in is lambda nonlocal not or pass raise return try while with yield match case",
			"True False None self", "#", `"'`},
		{"go golang", "break case chan const continue default defer else fallthrough for func go goto if import interface map package range return select struct switch type var",
			"true false nil iota", "//", "\"'`"},
		{"javascript js jsx mjs cjs typescript ts tsx node", "async await break case catch class const continue debugger default delete do else enum export extends finally for from function if implements import in instanceof interface let new of private protected public readonly return static super switch this throw try type typeof var void while with yield",
			"true false null undefined NaN", "//", "\"'`"},
		{"c h cpp c++ cc cxx hpp", "auto break case char class const continue default define delete do double else endif enum extern float for goto if ifdef ifndef include int long namespace new pragma private protected public register return short signed sizeof static struct switch template this typedef union unsigned using virtual void volatile while bool",
			"true false NULL nullptr", "//", `"'`},
		{"java kotlin kt csharp cs", "abstract boolean break byte case catch char class continue default do double else enum extends final finally float for fun if implements import instanceof int interface long namespace new override package private protected public return short static super switch this throw throws try using val var void volatile when while",
			"true false null", "//", `"'`},
		{"php", "abstract and array as break case catch class clone const continue declare default do echo else elseif empty endforeach endif endwhile extends final finally fn for foreach function global if implements include include_once instanceof interface isset list match namespace new or print private protected public require require_once return static switch throw trait try unset use var while xor yield",
			"true false null TRUE FALSE NULL", "// #", `"'`},
		{"ruby rb", "alias and begin break case class def defined do else elsif end ensure for if in module next not or redo require rescue retry return self super then undef unless until when while yield",
			"true false nil", "#", `"'`},
		{"rust rs", "as async await break const continue crate dyn else enum extern fn for if impl in let loop match mod move mut pub ref return self Self static struct super trait type unsafe use where while",
			"true false None Some Ok Err", "//", `"`},
		{"json jsonl json5", "", "true false null", "", `"`},
		{"yaml yml toml ini conf", "", "true false null yes no on off", "#", `"'`},
		{"sql mysql postgresql postgres psql sqlite", "add all alter and as asc begin by case commit create delete desc distinct drop else end exists from group having if in index inner insert into is join key left like limit not null offset on or order outer primary right select set table then union update values view when where",
			"true false", "--", `'"`},
	} {
		lg := &lang{kw: set(l.kw), consts: set(l.consts), line: strings.Fields(l.line), quotes: l.quotes}
		first := strings.Fields(l.names)[0]
		lg.block = l.line == "//" || first == "php" || first == "sql"
		lg.triple, lg.vars, lg.fold = first == "python", first == "php", first == "sql"
		for _, n := range strings.Fields(l.names) {
			langs[n] = lg
		}
	}
}

func set(words string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(words) {
		m[w] = true
	}
	return m
}

var shellNames = set("sh bash zsh shell console shellsession terminal")

// Highlighter colors one block of code, a line at a time. A string, comment or here-document can run over
// lines, so a block gets its own Highlighter; a line's colors depend only on the lines before it, so a
// streamed block never recolors what is already on screen.
type Highlighter struct {
	lang  *lang
	shell bool
	diff  bool   // a unified diff: + green, - red, @@ cyan, the rest gray
	open  string // generic: the closing mark of the comment or string the next line starts in

	// shell state
	quote    rune         // the next line starts inside this quote
	hd, next string       // the here-document being read; the one starting on the next line
	hdTabs   bool         // <<-: the end mark may be indented with tabs
	cmd      bool         // the next word is a command
	redir    bool         // the next word is a redirection's file
	cur      string       // the current command word (for "for x in", "sudo -u")
	target   string       // the current command's redirection file (cat > solve.py <<EOF: the document is python)
	doc      *Highlighter // colors the here-document's text; nil: as written
	subs     []byte       // open $( ( and <( : 's' colored, 'p' plain
	tick     bool         // inside a `command`
}

// NewHighlighter takes a language tag (```python), a file's extension (.py) or a shell name; nil when
// osm doesn't know the language.
func NewHighlighter(name string) *Highlighter {
	name = strings.ToLower(strings.TrimPrefix(name, "."))
	if shellNames[name] {
		return &Highlighter{shell: true, cmd: true}
	}
	if name == "diff" || name == "patch" {
		return &Highlighter{diff: true}
	}
	if l := langs[name]; l != nil {
		return &Highlighter{lang: l}
	}
	return nil
}

// Code colors one line with h (cleaned like Style), cut to width when width > 0.
func (s *Screen) Code(h *Highlighter, line string, width int) string {
	cs := h.Line(line)
	w := func(cs []cell) (n int) {
		for _, c := range cs {
			n += RuneWidth(c.r)
		}
		return n
	}
	if width > 0 && w(cs) > width {
		for w(cs) > width-1 {
			cs = cs[:len(cs)-1]
		}
		cs = append(cs, cell{'…', Dim})
	}
	return s.join(cs)
}

// Line splits one line into colored runes.
func (h *Highlighter) Line(line string) []cell {
	rs := []rune(line)
	switch {
	case h.shell:
		return h.shellLine(rs)
	case h.diff:
		st := Dim
		switch {
		case strings.HasPrefix(line, "+++"), strings.HasPrefix(line, "---"), strings.HasPrefix(line, "diff "):
			st = Bold
		case strings.HasPrefix(line, "+"):
			st = Green
		case strings.HasPrefix(line, "-"):
			st = Red
		case strings.HasPrefix(line, "@@"):
			st = Cyan
		}
		cs := make([]cell, len(rs))
		for i, r := range rs {
			cs[i] = cell{r, st}
		}
		return cs
	}
	return h.codeLine(rs)
}

func at(rs []rune, i int, s string) bool { return strings.HasPrefix(string(rs[i:]), s) }

func identStart(r rune) bool { return r == '_' || unicode.IsLetter(r) }
func identPart(r rune) bool  { return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r) }

// nextSolid: the first rune at or after i that isn't a blank, 0 at the end.
func nextSolid(rs []rune, i int) rune {
	for ; i < len(rs); i++ {
		if rs[i] != ' ' && rs[i] != '\t' {
			return rs[i]
		}
	}
	return 0
}

// isKey: a colon follows (after blanks), and not a second one (C++'s std::).
func isKey(rs []rune, i int) bool {
	for i < len(rs) && (rs[i] == ' ' || rs[i] == '\t') {
		i++
	}
	return i < len(rs) && rs[i] == ':' && (i+1 == len(rs) || rs[i+1] != ':')
}

// closeQuote: the index of the quote that ends a string whose body starts at i, -1 if it runs past the line.
func closeQuote(rs []rune, i int, q rune) int {
	for ; i < len(rs); i++ {
		if rs[i] == '\\' {
			i++
		} else if rs[i] == q {
			return i
		}
	}
	return -1
}

func (h *Highlighter) codeLine(rs []rune) []cell {
	var cs []cell
	add := func(st Style, part []rune) {
		for _, r := range part {
			cs = append(cs, cell{r, st})
		}
	}
	l, first := h.lang, true // first: no word yet on the line (a word then ':' is a key)
	for i := 0; i < len(rs); {
		if h.open != "" { // inside a comment or string from an earlier line
			st := map[bool]Style{true: Dim, false: Yellow}[h.open == "*/"]
			j := strings.Index(string(rs[i:]), h.open)
			if j < 0 {
				add(st, rs[i:])
				return cs
			}
			end := i + len([]rune(string(rs[i:])[:j])) + len([]rune(h.open))
			add(st, rs[i:end])
			i, h.open, first = end, "", false
			continue
		}
		r := rs[i]
		switch {
		case r == ' ' || r == '\t':
			add(Plain, rs[i:i+1])
			i++
			continue
		case l.block && at(rs, i, "/*"):
			h.open = "*/"
			add(Dim, rs[i:i+2])
			i += 2
			continue
		case l.triple && (at(rs, i, `"""`) || at(rs, i, "'''")):
			h.open = string(rs[i : i+3])
			add(Yellow, rs[i:i+3])
			i += 3
			continue
		}
		for _, m := range l.line {
			if at(rs, i, m) {
				add(Dim, rs[i:])
				return cs
			}
		}
		switch {
		case strings.ContainsRune(l.quotes, r):
			j := closeQuote(rs, i+1, r)
			if j < 0 {
				if r == '`' {
					h.open = "`"
				}
				add(Yellow, rs[i:])
				return cs
			}
			st := Yellow
			if isKey(rs, j+1) {
				st = Blue
			}
			add(st, rs[i:j+1])
			i = j + 1
		case l.vars && r == '$' && i+1 < len(rs) && identStart(rs[i+1]):
			j := i + 1
			for j < len(rs) && identPart(rs[j]) {
				j++
			}
			add(Cyan, rs[i:j])
			i = j
		case unicode.IsDigit(r) && (i == 0 || !identPart(rs[i-1])):
			j := i
			for j < len(rs) && (identPart(rs[j]) || rs[j] == '.') {
				j++
			}
			add(Cyan, rs[i:j])
			i = j
		case identStart(r):
			j := i
			for j < len(rs) && identPart(rs[j]) {
				j++
			}
			w := string(rs[i:j])
			st := Plain
			key := w
			if l.fold {
				key = strings.ToLower(w)
			}
			switch {
			case l.kw[key]:
				st = Magenta
			case l.consts[w]:
				st = Cyan
			case j < len(rs) && rs[j] == '(':
				st = Green
			case first && isKey(rs, j):
				st = Blue
			}
			add(st, rs[i:j])
			i = j
		default:
			add(Plain, rs[i:i+1])
			i++
			continue
		}
		first = false
	}
	return cs
}

var (
	shReserved = set("if then else elif fi for while until do done case esac function select time { } [[ ]] !")
	shCmdAfter = set("if then else elif while until do time { !") // a command follows these
	shPrecmd   = set("sudo exec nohup command builtin nice env doas")
	shOps      = set("|| && |& ;; ;&")
	shInterp   = map[string]string{"python": "py", "node": "js", "php": "php", "ruby": "rb", "bash": "sh", "sh": "sh",
		"zsh": "sh", "sqlite": "sql", "mysql": "sql", "psql": "sql"}
)

const shWordStop = " \t|&;()<>'\"`$\\"

// shellLine: commands green, keywords and strings yellow, $vars and $( ) cyan, comments gray, here-document
// text as written.
func (h *Highlighter) shellLine(rs []rune) []cell {
	var cs []cell
	add := func(st Style, part []rune) {
		for _, r := range part {
			cs = append(cs, cell{r, st})
		}
	}
	if h.hd != "" {
		t := string(rs)
		if h.hdTabs {
			t = strings.TrimLeft(t, "\t")
		}
		if t == h.hd {
			h.hd, h.cmd, h.doc = "", true, nil
		} else if h.doc != nil {
			return h.doc.Line(string(rs))
		}
		add(Plain, rs)
		return cs
	}
	word, cont := false, false // word: inside a word (no blank since it began); cont: the line ends with \
	i := 0
	if h.quote != 0 { // a string from the line before
		i = h.dquote(rs, 0, h.quote, h.quote == '"', add)
		word = true
	}
	for i < len(rs) {
		r := rs[i]
		switch {
		case r == ' ' || r == '\t':
			add(Plain, rs[i:i+1])
			i++
			word = false
		case r == '#' && !word:
			add(Dim, rs[i:])
			i = len(rs)
		case r == '\\':
			if i+1 == len(rs) {
				cont = true
			}
			n := min(i+2, len(rs))
			add(Plain, rs[i:n])
			i, word = n, true
		case r == '\'' || r == '"':
			h.wordStart(word)
			add(Yellow, rs[i:i+1])
			i = h.dquote(rs, i+1, r, r == '"', add)
			word = true
		case r == '$' && i+1 < len(rs) && rs[i+1] == '\'': // $'...': C escapes
			h.wordStart(word)
			add(Yellow, rs[i:i+2])
			i = h.dquote(rs, i+2, '\'', true, add)
			word = true
		case r == '$' && i+1 < len(rs) && rs[i+1] == '(':
			h.wordStart(word)
			add(Cyan, rs[i:i+2])
			h.subs = append(h.subs, 's')
			i, word, h.cmd, h.cur = i+2, false, true, ""
		case r == '$':
			h.wordStart(word)
			j := shVarEnd(rs, i)
			add(map[bool]Style{true: Cyan, false: Plain}[j > i+1], rs[i:j])
			i, word = j, true
		case r == '`':
			h.tick = !h.tick
			add(Cyan, rs[i:i+1])
			i++
			word, h.cmd = !h.tick, h.tick
		case r == ')':
			st := Plain
			if n := len(h.subs); n > 0 {
				if h.subs[n-1] == 's' {
					st = Cyan
				}
				h.subs = h.subs[:n-1]
			}
			add(st, rs[i:i+1])
			i, word, h.cmd = i+1, true, false
		case (r == '<' || r == '>') && i+1 < len(rs) && rs[i+1] == '(': // <( ): a command's output as a file
			add(Cyan, rs[i:i+2])
			h.subs = append(h.subs, 's')
			i, word, h.cmd, h.cur = i+2, false, true, ""
		case r == '<' || r == '>' || r == '&' && i+1 < len(rs) && rs[i+1] == '>' || !word && unicode.IsDigit(r) && shRedir(rs, i):
			j := i
			for j < len(rs) && unicode.IsDigit(rs[j]) {
				j++
			}
			for j < len(rs) && strings.ContainsRune("<>&|-", rs[j]) {
				j++
			}
			for j < len(rs) && unicode.IsDigit(rs[j]) && rs[j-1] == '&' { // 2>&1
				j++
			}
			op := strings.TrimLeft(string(rs[i:j]), "0123456789")
			add(Plain, rs[i:j])
			i, word = j, false
			if strings.HasPrefix(op, "<<") && !strings.HasPrefix(op, "<<<") {
				i = h.heredoc(rs, i, strings.HasSuffix(op, "-"), add)
			} else {
				h.redir = !strings.ContainsAny(op[len(op)-1:], "0123456789-") // 2>&1 and >&- name no file
			}
		case strings.ContainsRune("|&;(", r):
			n := 1
			if i+1 < len(rs) && shOps[string(rs[i:i+2])] {
				n = 2
			}
			if r == '(' {
				h.subs = append(h.subs, 'p')
			}
			add(Plain, rs[i:i+n])
			i, word, h.cmd, h.cur, h.redir, h.target = i+n, false, true, "", false, ""
		default:
			j := i
			for j < len(rs) && !strings.ContainsRune(shWordStop, rs[j]) {
				j++
			}
			w := string(rs[i:j])
			st := Plain
			switch {
			case word:
			case h.redir:
				h.redir, h.target = false, w
			case h.cmd && strings.HasPrefix(w, "-") && shPrecmd[h.cur]: // sudo -E: still before the command
			case h.cmd && shAssign(w): // X=1 cmd
			case h.cmd && shReserved[w]:
				st, h.cmd = Yellow, shCmdAfter[w]
				h.cur = w
			case h.cmd:
				st, h.cmd = Green, shPrecmd[w]
				h.cur = w
			case w == "]]" || w == "in" && (h.cur == "for" || h.cur == "case" || h.cur == "select"):
				st = Yellow
			}
			add(st, rs[i:j])
			i, word = j, true
		}
	}
	if !cont && h.quote == 0 { // a new line is a new command
		if h.next != "" { // the document's language: the file it goes to, else the program reading it
			h.hd, h.next = h.next, ""
			if h.doc = NewHighlighter(filepath.Ext(h.target)); h.doc == nil {
				h.doc = NewHighlighter(shInterp[strings.TrimRight(h.cur, "0123456789.")])
			}
		}
		h.cmd, h.redir, h.cur, h.target = true, false, "", ""
	}
	return cs
}

// wordStart: a word that begins with a quote or $ in command position is the command (not colored as one).
func (h *Highlighter) wordStart(inWord bool) {
	if !inWord && h.cmd {
		h.cmd = false
	}
	if !inWord {
		h.redir = false
	}
}

// dquote colors a string's body from i to its closing quote q (included); in "..." the $vars are cyan.
// esc: a backslash escapes the next rune ("..." and $'...', not '...'). An unclosed string carries on to the
// next line.
func (h *Highlighter) dquote(rs []rune, i int, q rune, esc bool, add func(Style, []rune)) int {
	h.quote = 0
	for i < len(rs) {
		switch {
		case esc && rs[i] == '\\':
			n := min(i+2, len(rs))
			add(Yellow, rs[i:n])
			i = n
		case rs[i] == q:
			add(Yellow, rs[i:i+1])
			return i + 1
		case q == '"' && rs[i] == '$' && shVarEnd(rs, i) > i+1:
			j := shVarEnd(rs, i)
			add(Cyan, rs[i:j])
			i = j
		default:
			add(Yellow, rs[i:i+1])
			i++
		}
	}
	h.quote = q
	return i
}

// heredoc reads the end mark after << (quoted or not); the document starts on the next line.
func (h *Highlighter) heredoc(rs []rune, i int, tabs bool, add func(Style, []rune)) int {
	j := i
	for j < len(rs) && (rs[j] == ' ' || rs[j] == '\t') {
		j++
	}
	k := j
	for k < len(rs) && !strings.ContainsRune(" \t|&;()<>", rs[k]) {
		k++
	}
	if mark := strings.Trim(string(rs[j:k]), `'"\`); mark != "" {
		h.next, h.hdTabs = mark, tabs
	}
	add(Plain, rs[i:k])
	return k
}

// shVarEnd: the end of $name, ${...}, $1 or $?; i+1 when the $ starts nothing.
func shVarEnd(rs []rune, i int) int {
	j := i + 1
	switch {
	case j >= len(rs):
	case rs[j] == '{':
		for j < len(rs) && rs[j] != '}' {
			j++
		}
		return min(j+1, len(rs))
	case identStart(rs[j]):
		for j < len(rs) && identPart(rs[j]) {
			j++
		}
		return j
	case unicode.IsDigit(rs[j]) || strings.ContainsRune("?@#$!*-", rs[j]):
		return j + 1
	}
	return i + 1
}

// shRedir: digits at i are a file descriptor (2>, 1>>).
func shRedir(rs []rune, i int) bool {
	for i < len(rs) && unicode.IsDigit(rs[i]) {
		i++
	}
	return i < len(rs) && (rs[i] == '>' || rs[i] == '<')
}

func shAssign(w string) bool {
	k, _, ok := strings.Cut(w, "=")
	if !ok || k == "" {
		return false
	}
	for i, r := range k {
		if !identPart(r) || i == 0 && unicode.IsDigit(r) {
			return false
		}
	}
	return true
}
