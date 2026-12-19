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
