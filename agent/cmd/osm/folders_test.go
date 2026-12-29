package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestProgramsThatAreLinksIntoTheHomeKeepTheirFolder(t *testing.T) {
	home := t.TempDir()
	put := func(path, text string) string {
		p := filepath.Join(home, path)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(text), 0o755)
		return p
	}
	link := func(to, name string) {
		os.MkdirAll(filepath.Join(home, ".local/bin"), 0o755)
		if err := os.Symlink(to, filepath.Join(home, ".local/bin", name)); err != nil {
			t.Fatal(err)
		}
	}
	put(".ssh/id", "key")
	put("Desktop/tools/keys.txt", "key")
	put(".local/share/uv/python/cpython/bin/python3", "\x7fELF")
	os.MkdirAll(filepath.Join(home, ".local/share/uv/tools/ropper/bin"), 0o755)
	os.Symlink(filepath.Join(home, ".local/share/uv/python/cpython/bin/python3"), filepath.Join(home, ".local/share/uv/tools/ropper/bin/python"))
	link(put(".local/share/uv/tools/ropper/bin/ropper", "#!"+home+"/.local/share/uv/tools/ropper/bin/python\nimport x"), "ropper")
	link(put("Desktop/tools/jadx/bin/jadx", "#!/bin/sh\n"), "jadx")
	link(put("Desktop/tools/one.py", "#!/usr/bin/python3\n"), "one")
	put("Desktop/tools/jwt/.venv/bin/python", "\x7fELF")
	put("Desktop/tools/jwt/jwt.py", "")
	put(".local/bin/jwt", "#!/bin/sh\n# see "+home+"/Desktop and "+home+"/.ssh/id\nexec "+home+"/Desktop/tools/jwt/.venv/bin/python "+home+"/Desktop/tools/jwt/jwt.py")
	link(put("Desktop/tools/other/bin/other", "#!/bin/sh\n"), "other")
	t.Setenv("PATH", filepath.Join(home, ".local/bin"))
	var want []string
	for _, p := range []string{".local/share/uv/tools/ropper", ".local/share/uv/python/cpython", "Desktop/tools/jadx", "Desktop/tools/one.py", "Desktop/tools/jwt"} {
		want = append(want, filepath.Join(home, p))
	}
	if got := programFolders(home, []string{"ropper", "jadx", "one", "jwt", "absent"}); !slices.Equal(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}
