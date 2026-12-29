package main

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"osm/internal/term"
)

// fakeHost: a machine with only these programs; each notes its call. go puts what it installs into $GOBIN.
func fakeHost(t *testing.T, scripts map[string]string) (bin string, calls func() string) {
	t.Helper()
	bin = t.TempDir()
	log := filepath.Join(bin, "calls")
	for n, s := range scripts {
		os.WriteFile(filepath.Join(bin, n), []byte("#!/bin/sh\necho \"$(basename $0) $*\" >> "+log+"\n"+s+"\n"), 0o755)
	}
	t.Setenv("PATH", bin)
	t.Setenv("GOBIN", bin)
	for _, n := range []string{"sh", "basename", "env"} {
		for _, d := range []string{"/usr/bin/", "/bin/"} {
			if _, err := os.Stat(d + n); err == nil {
				os.Symlink(d+n, filepath.Join(bin, n))
				break
			}
		}
	}
	return bin, func() string { b, _ := os.ReadFile(log); return string(b) }
}

func box(said *strings.Builder) *toolbox {
	return &toolbox{ctx: context.Background(), say: func(_ term.Style, s string) { said.WriteString(s + "\n") }}
}

const fakeGo = `case "$1" in install) n=${2%@*}; n=${n##*/}; echo x > "$GOBIN/$n"; /bin/chmod +x "$GOBIN/$n";; esac`

func TestInstallToolsInstallsWhatIsMissing(t *testing.T) {
	_, calls := fakeHost(t, map[string]string{"go": fakeGo, "uv": "", "apt-get": "", "sudo": "", "curl": "", "python3": "", "openssl": ""})
	names, err := wanted("")
	if got := strings.Join(names, " "); err != nil || got != "subfinder bbot amass naabu nmap chrome" {
		t.Fatal(got, err)
	}
	var said strings.Builder
	if err := box(&said).install(names); err == nil || !strings.Contains(said.String(), "install it yourself") { // a browser stays the user's
		t.Error(err, said.String())
	}
	for _, w := range []string{"go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest", "go install github.com/owasp-amass/amass/v4/cmd/amass@latest",
		"go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest", "uv tool install --python 3.12 bbot", "apt-get install -y nmap"} {
		if !strings.Contains(calls(), w) {
			t.Errorf("no %q in\n%s", w, calls())
		}
	}
	if strings.Contains(calls(), "nuclei") {
		t.Error("recon doesn't need nuclei")
	}
	if left := strings.Join(missing(true), " "); left != "bbot nmap chrome" { // the fakes for these install nothing
		t.Error(left)
	}
	if _, err := wanted("naabu; rm"); err == nil {
		t.Error("an unknown name was accepted")
	}
}

func TestInstallToolsForCTFs(t *testing.T) {
	_, calls := fakeHost(t, map[string]string{"go": fakeGo, "uv": "", "apt-get": "", "sudo": "", "python3": "", "gdb": ""})
	t.Setenv("HOME", t.TempDir())
	names, err := wanted("ctf")
	if err != nil || !slices.Contains(names, "angr") || slices.Contains(names, "gdb") || slices.Contains(names, "naabu") {
		t.Fatal(names, err)
	}
	var said strings.Builder
	if err := box(&said).install([]string{"angr", "tshark", "zbarimg", "ROPgadget", "dalfox", "one_gadget"}); err != nil {
		t.Error(err, said.String())
	}
	for _, w := range []string{"uv tool install --python 3.12 angr", "apt-get install -y tshark zbar-tools", "python3 -m pip install --user --break-system-packages ROPGadget", "go install github.com/hahwul/dalfox/v2@latest"} {
		if !strings.Contains(calls(), w) {
			t.Errorf("no %q in\n%s", w, calls())
		}
	}
	if !strings.Contains(said.String(), "one_gadget is yours to install: sudo gem install one_gadget") {
		t.Error(said.String())
	}
}

func TestInstallToolsWithoutAPassword(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root needs none")
	}
	_, calls := fakeHost(t, map[string]string{"go": fakeGo, "apt-get": "", "sudo": "echo 'a password is required'; exit 1"})
	var said strings.Builder
	if err := box(&said).install([]string{"nmap", "subfinder"}); err == nil || !strings.Contains(said.String(), "In a terminal: osm -install-tools") {
		t.Error(err, said.String())
	}
	if !strings.Contains(calls(), "sudo -n apt-get") || !strings.Contains(calls(), "go install") {
		t.Error("one failure must not stop the others, and sudo must not wait for a password:", calls())
	}
}

func TestUpdateToolsLeavesOthersBuildsAlone(t *testing.T) {
	bin, calls := fakeHost(t, map[string]string{"go": fakeGo, "subfinder": "", "bbot": "", "nmap": ""}) // none of these came from osm
	var said strings.Builder
	if err := box(&said).update(); err != nil {
		t.Error(err)
	}
	if strings.Contains(calls(), "go install") || !strings.Contains(said.String(), "subfinder: installed another way ("+bin) || !strings.Contains(said.String(), "nmap: your system's updates") {
		t.Error(calls(), said.String())
	}
}

func TestToolsCommand(t *testing.T) {
	bin, _ := fakeHost(t, map[string]string{"nmap": "echo Nmap version 7.94", "curl": ""})
	r := newChat(t, "")
	t.Setenv("PATH", bin)
	r.start()
	r.typeKeys("/tools\r")
	r.waitFor(t, "/install-tools all")
	for _, w := range []string{"✓ nmap       7.94", "✗ naabu      missing", "recon_ports", "recon_lookup, recon_probe"} {
		r.waitFor(t, w)
	}
	r.typeKeys("/install-tools nope\r")
	r.waitFor(t, `can't install "nope"`)
	r.exit(t)
}
