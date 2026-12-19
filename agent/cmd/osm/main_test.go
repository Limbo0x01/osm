package main

import (
	"os"
	"osm/internal/evidence"
	"path/filepath"
	"strings"
	"testing"
)

func TestFolderTaskUsesTheTrainedWording(t *testing.T) {
	d := t.TempDir()
	for _, f := range []string{"b.txt", "a.bin", "challenge.txt"} {
		os.WriteFile(filepath.Join(d, f), nil, 0o644)
	}
	got := folderTask(d, "Decode it.", "crypto", "OSM{...}")
	want := "CTF challenge (crypto): Decode it. Challenge files are in " + d + ", your shell's working directory " +
		"(a.bin, b.txt). The flag looks like OSM{...}. Use the tools to solve it, then reply with the flag."
	if got != want {
		t.Fatalf("got %q", got)
	}
}

func TestFolderTaskEmptyDirAndNoFormat(t *testing.T) {
	d := t.TempDir()
	got := folderTask(d, "", "misc", "")
	want := "CTF challenge (misc): Find the flag. Challenge files are in " + d + ", your shell's working directory " +
		"(no files). The flag looks like the usual CTF format PREFIX{...}, e.g. flag{...} or EGCTF{...}. " +
		"Use the tools to solve it, then reply with the flag."
	if got != want {
		t.Fatalf("got %q", got)
	}
}

func TestWebTask(t *testing.T) {
	got := webTask("http://127.0.0.1:8000", "login bypass.", "OSM{...}")
	want := "CTF challenge (web): A web app is running at http://127.0.0.1:8000 (reachable from your shell). " +
		"Login bypass. Find the flag. The flag looks like OSM{...}. Use the tools to solve it, then reply with the flag."
	if got != want {
		t.Fatalf("got %q", got)
	}
	if got := webTask("http://127.0.0.1:8000", "x", ""); !strings.HasPrefix(got, "CTF challenge (web): A web app is running at http://127.0.0.1:8000 (reachable from your shell). Find the flag. ") {
		t.Fatalf("short description must be dropped: %q", got)
	}
}

func TestReportedFlagPrefersTheTaskFormat(t *testing.T) {
	// the answer quoted the ciphertext next to the decoded flag: both were in tool output, both passed the gate
	found := []evidence.Verdict{{Claim: "RVP{i91h}", OK: true, ExecID: "e1"}, {Claim: "OSM{bad}", Reason: "not seen"},
		{Claim: "OSM{f91e}", OK: true, ExecID: "e2"}}
	if f, proof, rej := pickFlag(found, "OSM{...}"); f != "OSM{f91e}" || proof != "e2" || len(rej) != 1 {
		t.Fatalf("got %q %q %v", f, proof, rej)
	}
	if f, _, _ := pickFlag(found, ""); f != "RVP{i91h}" { // no format given: the first accepted
		t.Fatalf("got %q", f)
	}
}
