package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"osm/internal/tools"
)

func TestSnapshotAndRestore(t *testing.T) {
	dir, dest := t.TempDir(), filepath.Join(t.TempDir(), "cp")
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("one"), 0o755)
	os.Symlink("a.txt", filepath.Join(dir, "l"))
	os.MkdirAll(filepath.Join(dir, "\xff"), 0o755) // challenge folders have such names
	os.WriteFile(filepath.Join(dir, "\xff", "\xfe"), []byte("odd"), 0o644)
	if err := snapshot(dir, dest); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("changed"), 0o644)
	os.Chmod(filepath.Join(dir, "a.txt"), 0o644)
	os.MkdirAll(filepath.Join(dir, "new"), 0o755)
	os.WriteFile(filepath.Join(dir, "new", "b.txt"), []byte("b"), 0o644)
	os.Remove(filepath.Join(dir, "l"))
	removed, err := restore(dest, dir)
	if err != nil || removed != 1 {
		t.Fatalf("restore: removed %d, %v", removed, err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "a.txt"))
	st, _ := os.Stat(filepath.Join(dir, "a.txt"))
	if string(b) != "one" || st.Mode().Perm() != 0o755 {
		t.Fatalf("a.txt %q %v", b, st.Mode())
	}
	if b, _ := os.ReadFile(filepath.Join(dest, "\xff", "\xfe")); string(b) != "odd" {
		t.Fatalf("a name that isn't UTF-8: %q", b)
	}
	if l, err := os.Readlink(filepath.Join(dir, "l")); err != nil || l != "a.txt" {
		t.Fatalf("link %q %v", l, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "new")); err == nil {
		t.Fatal("a folder added since the checkpoint must go")
	}
}

func TestRestoreNeverWritesThroughALink(t *testing.T) {
	dir, dest, outside := t.TempDir(), filepath.Join(t.TempDir(), "cp"), filepath.Join(t.TempDir(), "victim")
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("one"), 0o644)
	os.WriteFile(outside, []byte("keep"), 0o644)
	snapshot(dir, dest)
	os.Remove(filepath.Join(dir, "a.txt"))
	os.Symlink(outside, filepath.Join(dir, "a.txt")) // the agent swapped the file for a link out of the folder
	if _, err := restore(dest, dir); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(outside); string(b) != "keep" {
		t.Fatalf("restore wrote through a link: %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "a.txt")); string(b) != "one" {
		t.Fatalf("a.txt %q", b)
	}
}

func TestSnapshotRefusesOverTheCap(t *testing.T) {
	defer func(n int64) { maxCheckpointFiles = n }(maxCheckpointFiles)
	maxCheckpointFiles = 3
	dir, dest := t.TempDir(), filepath.Join(t.TempDir(), "cp")
	for _, n := range []string{"1", "2", "3", "4"} {
		os.WriteFile(filepath.Join(dir, n), nil, 0o644)
	}
	err := snapshot(dir, dest)
	if es, _ := os.ReadDir(dest); err == nil || !strings.Contains(err.Error(), "more than 3 files") || len(es) != 0 {
		t.Fatalf("err %v, %d copied", err, len(es))
	}
}

func TestUndoAsksFirst(t *testing.T) {
	if !tools.JailWorks() {
		t.Skip("bubblewrap not usable here")
	}
	r := newChat(t, "", reply("", "echo x > made.txt"), reply("made-it", ""))
	r.start()
	r.typeKeys("make a file\r")
	r.waitFor(t, "made-it")
	made := filepath.Join(r.opts.Cwd, "made.txt")
	r.typeKeys("/undo\r")
	r.waitFor(t, "files added since are deleted")
	r.typeKeys("n")
	r.waitFor(t, "y: yes · n: no n")
	if _, err := os.Stat(made); err != nil {
		t.Fatal("n must keep the folder as it is")
	}
	r.typeKeys("/undo\r")
	r.waitFor(t, "y: yes · n: no n") // the second question looks the same until answered
	r.typeKeys("y")
	r.waitFor(t, "restored checkpoint 1")
	r.exit(t)
	if _, err := os.Stat(made); err == nil {
		t.Fatal("y must put the folder back")
	}
}

func TestRestoreOverReadOnlyFiles(t *testing.T) {
	dir, dest := t.TempDir(), filepath.Join(t.TempDir(), "cp")
	os.Mkdir(filepath.Join(dir, "ro"), 0o755)
	os.WriteFile(filepath.Join(dir, "ro", "chal.bin"), []byte("orig"), 0o444)
	os.Chmod(filepath.Join(dir, "ro"), 0o555) // challenge folders often come read-only
	t.Cleanup(func() { os.Chmod(filepath.Join(dir, "ro"), 0o755); os.Chmod(filepath.Join(dest, "ro"), 0o755) })
	if err := snapshot(dir, dest); err != nil {
		t.Fatal(err)
	}
	if _, err := restore(dest, dir); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "ro", "chal.bin")); string(b) != "orig" {
		t.Fatalf("chal.bin %q", b)
	}
}
