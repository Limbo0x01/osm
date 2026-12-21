package term

import (
	"bytes"
	"strings"
	"testing"
)

// marks shows a line's colors: g{curl} is green, y{} yellow, c{} cyan, m{} magenta, b{} blue, d{} gray.
func marks(cs []cell) string {
	code := map[Style]string{Green: "g", Yellow: "y", Cyan: "c", Magenta: "m", Blue: "b", Dim: "d", Red: "r"}
	var b strings.Builder
	for i := 0; i < len(cs); {
		j := i
		for j < len(cs) && cs[j].st == cs[i].st {
			j++
		}
		run := ""
		for _, c := range cs[i:j] {
			run += string(c.r)
		}
		if k := code[cs[i].st]; k != "" {
			run = k + "{" + run + "}"
		}
		b.WriteString(run)
		i = j
	}
	return b.String()
}

func checkBlock(t *testing.T, lang string, lines, want []string) {
	t.Helper()
	h := NewHighlighter(lang)
	if h == nil {
		t.Fatalf("no highlighter for %q", lang)
	}
	for i, l := range lines {
		if got := marks(h.Line(l)); got != want[i] {
			t.Errorf("%s line %d %q\n got  %s\n want %s", lang, i+1, l, got, want[i])
		}
	}
}

func TestShellColorsLikeZsh(t *testing.T) {
	checkBlock(t, "bash", []string{
		`curl -s "http://$HOST/x" | grep -i 'flag{' > out.txt # note`,
		`for f in *.txt; do cat "$f"; done`,
		`echo $(id -u) ${HOME} 2>&1 && X=1 sudo -E env`,
		`[[ -f a ]] || ls`,
		`curl -s \`,
		`  -H 'a: b' https://t/`,
		`cat > x.py <<'EOF'`,
		`import os  # python: x.py`,
		`EOF`,
		`python3 - <<EOF`,
		`print(1)`,
		`EOF`,
		`cat <<EOF > notes.txt`,
		`echo not a command`,
		`EOF`,
		`python3 -c "`,
		`print($x)`,
		`"; id`,
		`diff <(ls a) <(ls b) 2>/dev/null`,
	}, []string{
		`g{curl} -s y{"http://}c{$HOST}y{/x"} | g{grep} -i y{'flag{'} > out.txt d{# note}`,
		`y{for} f y{in} *.txt; y{do} g{cat} y{"}c{$f}y{"}; y{done}`,
		`g{echo} c{$(}g{id} -uc{)} c{${HOME}} 2>&1 && X=1 g{sudo} -E g{env}`,
		`y{[[} -f a y{]]} || g{ls}`,
		`g{curl} -s \`,
		`  -H y{'a: b'} https://t/`,
		`g{cat} > x.py <<'EOF'`,
		`m{import} os  d{# python: x.py}`,
		`EOF`,
		`g{python3} - <<EOF`,
		`g{print}(c{1})`,
		`EOF`,
		`g{cat} <<EOF > notes.txt`,
		`echo not a command`,
		`EOF`,
		`g{python3} -c y{"}`,
		`y{print(}c{$x}y{)}`,
		`y{"}; g{id}`,
		`g{diff} c{<(}g{ls} ac{)} c{<(}g{ls} bc{)} 2>/dev/null`,
	})
}

func TestCodeColorsByLanguage(t *testing.T) {
	checkBlock(t, "python", []string{
		`def f(x):  # c`,
		`    return "a" if x else None`,
		`s = """doc`,
		`still doc"""; n = 0x1F`,
	}, []string{
		`m{def} g{f}(x):  d{# c}`,
		`    m{return} y{"a"} m{if} x m{else} c{None}`,
		`s = y{"""doc}`,
		`y{still doc"""}; n = c{0x1F}`,
	})
	checkBlock(t, "json", []string{`{"a": 1, "b": [true, "x\"y"]}`},
		[]string{`{b{"a"}: c{1}, b{"b"}: [c{true}, y{"x\"y"}]}`})
	checkBlock(t, ".go", []string{"/* a", "b */ x := `raw", "end` // c", "std::cout"},
		[]string{"d{/* a}", "d{b */} x := y{`raw}", "y{end`} d{// c}", "std::cout"})
	checkBlock(t, "sql", []string{`SELECT * FROM users WHERE id = 1 -- x`},
		[]string{`m{SELECT} * m{FROM} users m{WHERE} id = c{1} d{-- x}`})
	checkBlock(t, "yaml", []string{`- name: web  # svc`}, []string{`- b{name}: web  d{# svc}`})
	checkBlock(t, "php", []string{`echo $user['id'];`}, []string{`m{echo} c{$user}[y{'id'}];`})
	if NewHighlighter("") != nil || NewHighlighter("brainfuck") != nil {
		t.Fatal("unknown languages must not be colored")
	}
}

func TestCodeCutsToWidthAndCleans(t *testing.T) {
	var buf bytes.Buffer
	s := NewScreen(&buf, true)
	got := s.Code(NewHighlighter("sh"), "echo hello world", 10)
	if string(plain(got)) != "echo hell…" || !strings.Contains(got, "\x1b[32mecho\x1b[0m") {
		t.Fatalf("cut: %q", got)
	}
	if got := s.Code(NewHighlighter("sh"), "echo \x1b]52;c;eA==\x07x", 0); strings.ContainsAny(got[5:], "\x07") || strings.Contains(got, "\x1b]") {
		t.Fatalf("escape not cleaned: %q", got)
	}
}

func TestDiffColors(t *testing.T) {
	checkBlock(t, "diff", []string{"--- a/x", "+++ b/x", "@@ -1 +1 @@", "-old", "+new", " same"},
		[]string{"--- a/x", "+++ b/x", "c{@@ -1 +1 @@}", "r{-old}", "g{+new}", "d{ same}"})
}
