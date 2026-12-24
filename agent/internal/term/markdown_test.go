package term

import (
	"strings"
	"testing"
)

func TestMarkdownPlain(t *testing.T) {
	s := NewScreen(nil, false)
	got := strings.Join(s.Markdown("# Title\nThe **flag** is `OSM{x}`.\n- one\n* two\n> quoted\n```\na **b** `c`\n```\n---", 80), "\n")
	want := "Title\nThe flag is OSM{x}.\n• one\n• two\n│ quoted\n  a **b** `c`\n" + strings.Repeat("─", 40)
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestMarkdownStyles(t *testing.T) {
	s := NewScreen(nil, true)
	got := strings.Join(s.Markdown("a **b** `c` 2 ** 3", 80), "")
	if !strings.Contains(got, "\x1b[1mb\x1b[0m") || !strings.Contains(got, "\x1b[36mc\x1b[0m") || !strings.Contains(got, "2 ** 3") {
		t.Fatalf("%q", got)
	}
	if strings.Contains(strings.Join(s.Markdown("x \x1b]0;pwn\x07 **\x1b[2Jy**", 80), ""), "\x1b]") {
		t.Fatal("control sequences from the model must be cleaned")
	}
}

func TestMarkdownWrapsAtWords(t *testing.T) {
	s := NewScreen(nil, false)
	got := s.Markdown("- alpha beta gamma delta\nsupercalifragilistic", 14)
	if want := "• alpha beta|  gamma delta|supercalifragi|listic"; strings.Join(got, "|") != want {
		t.Fatalf("got %q, want %q", strings.Join(got, "|"), want)
	}
	for _, l := range got {
		if len([]rune(l)) > 14 {
			t.Fatalf("line wider than 14: %q", l)
		}
	}
}

// A fenced block with a known language tag is colored; an untagged one keeps the one code color.
func TestMarkdownCodeBlocksByLanguage(t *testing.T) {
	s := NewScreen(nil, true)
	got := s.Markdown("```bash\ncurl -s 'http://t/' # go\n```\n```python\nimport os\n```\n```\nraw log\n```", 80)
	if len(got) != 3 || got[0] != "  \x1b[32mcurl\x1b[0m -s \x1b[33m'http://t/'\x1b[0m \x1b[2m# go\x1b[0m" ||
		got[1] != "  \x1b[35mimport\x1b[0m os" || got[2] != "\x1b[36m  raw log\x1b[0m" {
		t.Fatalf("%q", got)
	}
}

// A table is drawn as a box sized to its cells, header bold; too wide, it stays as written. A table at the end of
// a streamed text is held back until it is complete.
func TestMarkdownTables(t *testing.T) {
	s := NewScreen(nil, false)
	got := strings.Join(s.Markdown("Ports:\n| port | service |\n|---|:--|\n| 22 | ssh |\n| 8080 | `http-alt` |\ndone", 80), "\n")
	want := "Ports:\n" +
		"┌──────┬──────────┐\n" +
		"│ port │ service  │\n" +
		"├──────┼──────────┤\n" +
		"│ 22   │ ssh      │\n" +
		"│ 8080 │ http-alt │\n" +
		"└──────┴──────────┘\n" +
		"done"
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
	if got := s.Markdown("| a | b |\n| 1 | 2 |", 8); got[0] != "| a | b |" { // 13 wide on an 8-column screen
		t.Fatalf("too wide: %q", got)
	}
	got = strings.Join(s.Markdown("| host | how known |\n|---|---|\n| a.acme.test | certs and dns, twice |\n| b | x |", 32), "\n")
	want = "┌─────────────┬────────────────┐\n" +
		"│ host        │ how known      │\n" +
		"├─────────────┼────────────────┤\n" +
		"│ a.acme.test │ certs and dns, │\n" +
		"│             │ twice          │\n" +
		"├─────────────┼────────────────┤\n" +
		"│ b           │ x              │\n" +
		"└─────────────┴────────────────┘"
	if got != want {
		t.Fatalf("wrapped:\n%s\nwant:\n%s", got, want)
	}
	for _, c := range []struct {
		text string
		want int
	}{{"intro\n| a |\n| 1 |", 6}, {"| a |\n| 1 |", 0}, {"intro\n| a |\nafter", 17}, {"no table", 8}} {
		if got := TableEnd(c.text); got != c.want {
			t.Errorf("TableEnd(%q) = %d, want %d", c.text, got, c.want)
		}
	}
}

// *emphasis* is italic; the stars of a scope, a glob or a product stay.
func TestMarkdownItalics(t *testing.T) {
	s := NewScreen(nil, true)
	if got := s.Markdown("the *only* host (*very odd*).", 80)[0]; got != "the \x1b[3monly\x1b[0m host (\x1b[3mvery odd\x1b[0m)." {
		t.Errorf("%q", got)
	}
	for _, l := range []string{"*.acme.test, *.b.test and *.web-pr.*", "2*3*4", "a * b * c", "SELECT * FROM t; ls *a*b"} {
		if got := s.Markdown(l, 80)[0]; got != l {
			t.Errorf("%q became %q", l, got)
		}
	}
}
