package config

import (
	"os"
	"osm/internal/tools"
	"path/filepath"
	"strings"
	"testing"
)

func TestWorkspaces(t *testing.T) {
	t.Setenv(WorkspaceEnv, "")
	path := filepath.Join(t.TempDir(), ".osm", "config.json")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	load := func() *Config { t.Helper(); c, err := Load(path); must(err); return c }
	must(Update(path, func(c *Config) {
		c.Model, c.Scope, c.Headers = "p/m", "*.acme.test", map[string]string{"X-Bug-Bounty": "me"}
		c.Accounts = map[string]tools.Account{"alice": {Scope: "*.acme.test"}}
	}))
	must(tools.Remember(load().NotesFile(path), "staging needs a header"))

	// the first one takes over what was set
	must(Create(path, "acme", "", ""))
	must(Use(path, "acme"))
	c := load()
	if c.Open() != "acme" || c.Scope != "*.acme.test" || c.Headers["X-Bug-Bounty"] != "me" || len(c.Accounts) != 1 || len(tools.Notes(c.NotesFile(path))) != 1 {
		t.Fatalf("the first workspace lost something: %+v", c)
	}
	if b, _ := os.ReadFile(path); strings.Contains(string(b), "acme.test") || strings.Contains(string(b), "alice") {
		t.Errorf("config.json still holds the target:\n%s", b)
	}

	// the next one starts with nothing of it, and changes don't reach the first
	must(Create(path, "shop", tools.CTF, ""))
	must(Use(path, "shop"))
	c = load()
	if c.Scope != defaultScope || len(c.Headers)+len(c.Accounts)+len(tools.Notes(c.NotesFile(path))) != 0 || c.Model != "p/m" {
		t.Fatalf("a new workspace isn't empty, or lost the model: %+v", c)
	}
	if a, err := LoadIn(path, "acme"); err != nil || a.Focus() != tools.Bounty || c.Focus() != tools.CTF {
		t.Errorf("one without a kind is for bug bounty: %v, and shop for CTFs: %s", err, c.Focus())
	}
	must(Update(path, func(c *Config) { c.Scope, c.Rate = "shop.test", 3 }))
	if a, err := LoadIn(path, "acme"); err != nil || a.Scope != "*.acme.test" || a.Rate != 0 {
		t.Errorf("acme changed: %+v %v", a, err)
	}

	// another process opens acme: this one stays in shop, also when it saves
	b, err := LoadIn(path, "acme")
	must(err)
	b.Workspace = "acme"
	must(b.Save(path))
	must(Update(path, func(c *Config) { c.Rate = 4 }))
	if c = load(); c.Open() != "shop" || c.Rate != 4 || c.Workspace != "acme" {
		t.Errorf("open %s, rate %d, last %s", c.Open(), c.Rate, c.Workspace)
	}

	for _, bad := range []string{"", "..", "../x", "a/b", ".hidden", "shop"} {
		if Create(path, bad, "", "") == nil {
			t.Errorf("made a workspace %q", bad)
		}
	}
	if Remove(path, "..") == nil || Use(path, "nope") == nil {
		t.Error("worked on a workspace that isn't there")
	}
	must(Remove(path, "acme"))
	if l := Workspaces(path); len(l) != 1 || l[0] != "shop" {
		t.Errorf("left: %v", l)
	}
	os.Setenv(WorkspaceEnv, "") // the last one opened is gone: this machine only, never another target's scope
	if c = load(); c.Scope != defaultScope || len(c.Accounts) != 0 {
		t.Errorf("without its workspace: %+v", c)
	}
}
