package tools

import (
	"context"
	"strings"
	"testing"
)

func TestLoadAddsAGroupsSchemas(t *testing.T) {
	tl := newFiles(t)
	tl.Extra = &Extra{}
	ctx := context.Background()
	if s := string(tl.Schema()); !strings.Contains(s, `"load"`) || strings.Contains(s, `"read"`) {
		t.Fatalf("before: %s", s)
	}
	if r := tl.Call(ctx, "read", `{"path":"x"}`); r.Out != `(not loaded: load "files" first)` {
		t.Fatalf("unloaded read: %q", r.Out)
	}
	if r := tl.Call(ctx, "load", `{"name":"files"}`); r.Out != "loaded files: read, edit, write, grep, glob" || r.Ran {
		t.Fatalf("load: %+v", r)
	}
	if s := string(tl.Schema()); !strings.Contains(s, `"read"`) || !strings.Contains(s, `"glob"`) {
		t.Fatalf("after: %s", s)
	}
	if r := tl.Call(ctx, "load", `{"name":"nosuch"}`); !strings.Contains(r.Out, "files") {
		t.Fatalf("unknown: %q", r.Out)
	}
	tl.Extra = nil
	if strings.Contains(string(tl.Schema()), "load") {
		t.Fatal("one-shot schema changed")
	}
	if r := tl.Call(ctx, "read", `{"path":"x"}`); !strings.HasPrefix(r.Out, "unknown tool") {
		t.Fatalf("one-shot must not run extra tools: %q", r.Out)
	}
}
