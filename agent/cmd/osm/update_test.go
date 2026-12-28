package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The chat says that a newer release is out, /update installs it, and your own changes are kept, never overwritten.
func TestUpdate(t *testing.T) {
	old := version
	defer func() { version = old }()
	version = "v0.2.9-3-gabc1234"
	origin, clone := t.TempDir(), filepath.Join(t.TempDir(), "osm")
	git := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@t.test"}, args...)...)
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %s", args, b)
		}
	}
	put := func(dir, text string) {
		os.MkdirAll(filepath.Join(dir, "agent"), 0o755)
		os.WriteFile(filepath.Join(dir, "agent", "setup.sh"), []byte("#!/bin/sh\necho "+text+" > built\n"), 0o755)
	}
	git(origin, "init", "-q", "-b", "main")
	put(origin, "nine")
	git(origin, "add", ".")
	git(origin, "commit", "-qm", "9")
	git(origin, "tag", "v0.2.9")
	git(origin, "clone", "-q", origin, clone)

	built := func() string {
		b, _ := os.ReadFile(filepath.Join(clone, "agent", "built"))
		return strings.TrimSpace(string(b))
	}
	session := func(want string, keys ...string) {
		t.Helper()
		r := newChat(t, "")
		r.opts.Clone = clone
		r.start()
		if len(keys) > 0 {
			r.typeKeys(keys...)
		}
		r.waitFor(t, want)
		r.exit(t)
	}
	session("is the newest version", "/update\r")
	put(origin, "ten")
	git(origin, "commit", "-qam", "10")
	for _, tag := range []string{"v0.2.10", "v0.3.0-rc1", "v0.1.99"} { // 10 > 9; no pre-releases
		git(origin, "tag", tag)
	}
	session("osm v0.2.10 is out")
	os.WriteFile(filepath.Join(clone, "notes.txt"), []byte("mine"), 0o644) // uncommitted work of your own
	session("your local changes kept", "/update\r")
	if built() != "ten" {
		t.Fatalf("built %q", built())
	}
	if b, _ := os.ReadFile(filepath.Join(clone, "notes.txt")); string(b) != "mine" {
		t.Fatal("local changes lost in the update")
	}
	git(clone, "switch", "-qc", "work") // your own branch and commit stay too
	os.WriteFile(filepath.Join(clone, "mine.txt"), []byte("mine"), 0o644)
	git(clone, "add", ".")
	git(clone, "commit", "-qm", "mine")
	put(origin, "eleven")
	git(origin, "commit", "-qam", "11")
	git(origin, "tag", "v0.2.11")
	session("updated to v0.2.11", "/update\r")
	if built() != "eleven" {
		t.Fatalf("built %q", built())
	}
	if _, err := os.Stat(filepath.Join(clone, "mine.txt")); err != nil {
		t.Fatal("your commit was lost in the update")
	}
	put(origin, "twelve")
	git(origin, "commit", "-qam", "12")
	git(origin, "tag", "v0.2.12")
	put(clone, "clash") // the same file the release changes: a real conflict
	session("kept in git stash", "/update\r")
	if out, _ := exec.Command("git", "-C", clone, "status", "--porcelain").Output(); len(out) > 0 {
		t.Fatalf("tree left half-merged: %s", out)
	}
	if out, _ := exec.Command("git", "-C", clone, "stash", "list").Output(); len(out) == 0 {
		t.Fatal("conflicting changes not kept in the stash")
	}
	git(clone, "stash", "drop")
	version = "dev"
	session("wasn't built by setup.sh", "/update\r")
}
