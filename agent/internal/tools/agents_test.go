package tools

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestAgents(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for name, text := range map[string]string{
		"api.md":     "---\ndescription: \"tests one API: every method\"\naccess: read\nmodel: big/m-1\n---\nTry each method.\n\n---\nEnd.",
		"typo.md":    "---\naccess: raed\n---\nx",
		"plain.md":   "Just do it.",
		"bad na.md":  "x",
		"readme.txt": "x",
	} {
		os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600)
	}
	want := []Agent{explorer,
		{Name: "api", Desc: "tests one API: every method", Prompt: "Try each method.\n\n---\nEnd.", Model: "big/m-1", ReadOnly: true},
		{Name: "plain", Prompt: "Just do it."},
		{Name: "typo", Prompt: "x", ReadOnly: true}}
	if got := Agents(dir); !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v", got)
	}
	os.WriteFile(filepath.Join(dir, "explore.md"), []byte("mine"), 0o600)
	if got := Agents(dir); len(got) != 4 || got[0].Prompt != "mine" {
		t.Fatalf("the user's explore replaces the built-in one: %+v", got)
	}
}
