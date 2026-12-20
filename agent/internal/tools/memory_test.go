package tools

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestMemoryNotes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "memory", "notes.md")
	if err := Remember(path, "a"); err != nil {
		t.Fatal(err)
	}
	Remember(path, "b\nc")
	if n := Notes(path); !slices.Equal(n, []string{"a", "b c"}) {
		t.Fatalf("notes %q", n)
	}
	if err := Forget(path, 1); err != nil || !slices.Equal(Notes(path), []string{"b c"}) {
		t.Fatalf("forget 1: %v %q", err, Notes(path))
	}
	if Forget(path, 5) == nil {
		t.Fatal("forgetting a note that isn't there must fail")
	}
	tl := newFiles(t)
	tl.Extra = &Extra{Memory: path}
	ctx := context.Background()
	if r := tl.Call(ctx, "load", `{"name":"memory"}`); !strings.HasPrefix(r.Out, "loaded memory: remember\nnotes from earlier sessions:\n") || !strings.Contains(r.Out, "1. b c") {
		t.Fatalf("load memory: %q", r.Out)
	}
	if r := tl.Call(ctx, "remember", `{"note":"d"}`); r.Out != "noted" || Notes(path)[1] != "d" {
		t.Fatalf("remember: %q %q", r.Out, Notes(path))
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode())
	}
}
