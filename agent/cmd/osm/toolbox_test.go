package main

import (
	"archive/zip"
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"osm/internal/term"
	"osm/internal/tools"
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
	_, names, big, err := ctfPlan(os.Getenv("HOME"), "")
	if err != nil || !slices.Contains(names, "angr") || slices.Contains(names, "gdb") || slices.Contains(names, "naabu") || slices.Contains(names, "sage") || !slices.Contains(big, "sage") {
		t.Fatal(names, big, err)
	}
	var said strings.Builder
	if err := box(&said).install([]string{"angr", "tshark", "zbarimg", "ROPgadget", "dalfox"}); err != nil {
		t.Error(err, said.String())
	}
	for _, w := range []string{"uv tool install --python 3.12 angr", "apt-get install -y tshark zbar-tools", "python3 -m pip install --user --break-system-packages ROPGadget", "go install github.com/hahwul/dalfox/v2@latest"} {
		if !strings.Contains(calls(), w) {
			t.Errorf("no %q in\n%s", w, calls())
		}
	}
}

func TestCTFToolsAsksAndKnowsItsCategories(t *testing.T) {
	fakeHost(t, map[string]string{"gdb": ""})
	home := t.TempDir()
	t.Setenv("HOME", home)
	var asked []string
	choose := func(arg string, answers ...string) ([]string, error) {
		asked = nil
		return ctfChoose(home, arg, func(term.Style, string) {}, func(q string) (string, bool) {
			asked = append(asked, q)
			if len(answers) < len(asked) {
				return "", false
			}
			return answers[len(asked)-1], true
		})
	}
	if names, err := choose("pwn, ctf-crypto", "", "y"); err != nil || !slices.Contains(names, "one_gadget") || !slices.Contains(names, "RsaCtfTool") || slices.Contains(names, "zsteg") || slices.Contains(names, "gdb") || !slices.Contains(names, "ghidra") || slices.Contains(names, "sage") {
		t.Error(names, err, asked) // Enter for the small ones; the big ones each want a y
	}
	if names, err := choose("pwn", "n"); err != nil || len(names) != 0 {
		t.Error(names, err)
	}
	if names, err := choose("pwn"); err != nil || len(names) != 0 { // Esc, or no terminal
		t.Error(names, err)
	}
	if _, err := choose("pwn; rm"); err == nil || len(asked) != 0 {
		t.Error("an unknown category was accepted")
	}
}

// ctfSkills: what the installer of github.com/ljagiello/ctf-skills knows (at a6106aa), and what stands for it here.
var ctfSkills = map[string]string{
	"system": "gdb radare2:r2 binutils:objdump binwalk foremost libimage-exiftool-perl:exiftool tshark sleuthkit:fls ffmpeg steghide testdisk john pcapfix nmap whois dnsutils:dig hashcat strace ltrace imagemagick:convert curl jq apktool upx qemu-system-x86:qemu-system-x86_64 sagemath:sage qrencode libzbar0:zbarimg",
	"python": "angr frida-tools:frida qiling:qltool flask-unsign sqlmap ropper ROPgadget volatility3:vol oletools:olevba",
	"other":  "one_gadget seccomp-tools zsteg ffuf PayloadsAllTheThings pwndbg RsaCtfTool crypto-attacks pycdc ysoserial checksec",
	"cross":  "qemu-user:qemu-aarch64 gdb-multiarch",
	"ai-ml":  "torch:ctf-torch",
}

const ctfSkillsLibraries = "pwntools pycryptodome z3-solver sympy gmpy2 hashpumpy fpylll py-ecc ecdsa requests httpx yara-python pefile capstone r2pipe keystone-engine unicorn pyelftools scapy pillow numpy matplotlib shodan uncompyle6 lief dnspython dnslib segno dissect-cobaltstrike python-evtx scipy librosa scikit-learn opencv-python-headless pymongo impacket brotli exrex stegano heatshrink2"

// Not here on purpose: dnSpy runs on Windows only (ilspycmd reads the same files), MCP servers are added with /mcp, tavily needs an account.
func TestCTFToolsCoverCTFSkills(t *testing.T) {
	inACategory := map[string]bool{}
	for _, kind := range ctfKinds {
		n := 0
		for _, k := range kits {
			if slices.Contains(strings.Fields(k.books), "ctf-"+kind) {
				inACategory[k.name] = true
				n++
			}
		}
		if n == 0 {
			t.Errorf("category %s is empty", kind)
		}
		for _, p := range strings.Fields(ctfAlso[kind]) {
			inACategory[p] = true
		}
	}
	for _, list := range ctfSkills {
		for _, it := range strings.Fields(list) {
			theirs, ours, _ := strings.Cut(it, ":")
			if !inACategory[cmp.Or(ours, theirs)] {
				t.Errorf("%s isn't covered", theirs)
			}
		}
	}
	for _, l := range strings.Fields(ctfSkillsLibraries) {
		if !strings.Contains("\n"+ctfPythonLock, "\n"+l+"==") {
			t.Errorf("ctf-python lacks %s", l)
		}
	}
	for _, k := range kits {
		if !slices.ContainsFunc(append(slices.Clone(ctfKinds), sortedKeys(workKinds)...), func(kind string) bool { return inKind(k.books, kind) }) {
			t.Errorf("%s: no category offers it", k.name)
		}
		how, what, _ := strings.Cut(k.from, " ")
		if known := slices.Contains([]string{"system", "python", "pip", "go"}, how) && what != ""; !known && (how != "home" || homeTools[k.name].make == nil) {
			t.Errorf("%s: no way to install it: %q", k.name, k.from)
		}
	}
}

func TestHomeToolsAreMadeWholeOrNotAtAll(t *testing.T) {
	_, calls := fakeHost(t, map[string]string{"gem": `case "$*" in *zsteg*) exit 1;; esac; /bin/mkdir -p "$4/bin"; : > "$4/bin/one_gadget"`, "git": "", "ruby": "", "make": "", "gcc": "", "python3": ""})
	home := t.TempDir()
	t.Setenv("HOME", home)
	theirs := filepath.Join(home, "tools/pyinstxtractor/mine.txt")
	os.MkdirAll(filepath.Dir(theirs), 0o755)
	os.WriteFile(theirs, []byte("x"), 0o644)
	var said strings.Builder
	err := box(&said).install([]string{"one_gadget", "zsteg", "pyinstxtractor", "crypto-attacks"})
	if err == nil || !strings.Contains(err.Error(), "zsteg didn't install") || !strings.Contains(err.Error(), "not from osm") || strings.Contains(err.Error(), "crypto") {
		t.Error(err)
	}
	start, _ := os.ReadFile(filepath.Join(home, ".local/bin/one_gadget"))
	if dir := filepath.Join(home, "tools/one_gadget"); !strings.Contains(string(start), `GEM_HOME="`+dir+`"`) || !strings.Contains(string(start), "exec '"+dir+"/bin/one_gadget' \"$@\"") {
		t.Errorf("%s", start)
	}
	if exists(filepath.Join(home, "tools/zsteg")) || exists(filepath.Join(home, ".local/bin/zsteg")) || !exists(theirs) || !exists(filepath.Join(home, "tools/crypto-attacks")) {
		t.Error("half a tool stayed, or somebody else's went")
	}
	if !strings.Contains(calls(), "fetch -q --depth 1 https://github.com/jvdsn/crypto-attacks d42a3df980bf029f682f218fa2893ed2d6af98d8") {
		t.Error(calls())
	}
	os.WriteFile(filepath.Join(home, ".local/bin/zsteg"), []byte("mine"), 0o755)
	if err := box(&said).starter("zsteg", home); err == nil || !strings.Contains(err.Error(), "not from osm") {
		t.Error("somebody else's program was replaced", err)
	}
	if err := box(&said).starter("new", filepath.Join(home, "gone")); err == nil || exists(filepath.Join(home, ".local/bin/new")) {
		t.Error("a start script for nothing")
	}
}

func TestDownloadsAreCheckedAndUnpacked(t *testing.T) {
	var z bytes.Buffer
	w := zip.NewWriter(&z)
	h := &zip.FileHeader{Name: "jadx-1/bin/jadx"}
	h.SetMode(0o755)
	f, _ := w.CreateHeader(h)
	f.Write([]byte("#!/bin/sh\n"))
	w.Close()
	asked := 0
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		if asked++; asked == 1 { // a hiccup
			rw.WriteHeader(http.StatusBadGateway)
			return
		}
		rw.Write(z.Bytes())
	}))
	defer srv.Close()
	defer func(d time.Duration) { retryWait = d }(retryWait)
	retryWait = time.Millisecond
	var said strings.Builder
	b, dir := box(&said), t.TempDir()
	if err := b.unpack(dir, srv.URL+"/x.zip", strings.Repeat("0", 64)); err == nil || !strings.Contains(err.Error(), "SHA-256") || exists(filepath.Join(dir, "bin")) || asked != 2 {
		t.Error(err, asked) // again after the hiccup, not after a wrong file
	}
	if err := b.unpack(dir, srv.URL+"/x.zip", fmt.Sprintf("%x", sha256.Sum256(z.Bytes()))); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(filepath.Join(dir, "bin/jadx")); err != nil || st.Mode()&0o100 == 0 || exists(filepath.Join(dir, ".archive")) {
		t.Error(st, err)
	}
	if !has("xz") {
		t.Skip("no xz here")
	}
	src, dir := t.TempDir(), t.TempDir()
	os.MkdirAll(filepath.Join(src, "pwndbg/bin"), 0o755)
	os.WriteFile(filepath.Join(src, "pwndbg/bin/pwndbg"), []byte("x"), 0o755)
	tar, err := exec.Command("tar", "-cJ", "-C", src, "./").Output() // "./" and then the folder, as pwndbg's
	if err != nil {
		t.Fatal(err)
	}
	z.Reset()
	z.Write(tar)
	if err := b.unpack(dir, srv.URL+"/x.tar.xz", fmt.Sprintf("%x", sha256.Sum256(tar))); err != nil || !exists(filepath.Join(dir, "bin/pwndbg")) || exists(filepath.Join(dir, ".out")) {
		t.Error(err)
	}
}

func TestAPackageThatIsMissingDoesntCostTheOthers(t *testing.T) {
	_, calls := fakeHost(t, map[string]string{"apt-get": `case "$*" in *pcapfix*) exit 1;; esac`, "sudo": `[ "$1" = -n ] && shift; case "$1" in apt-get) "$@";; esac`, "python3": ""})
	var said strings.Builder
	err := box(&said).install([]string{"strace", "pcapfix", "whois"})
	if err == nil || strings.Contains(err.Error(), "strace") || !strings.Contains(calls(), "\napt-get install -y strace\n") || !strings.Contains(calls(), "\napt-get install -y whois\n") {
		t.Error(err, calls())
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

// The numbers on the README's cards are the ones in the code.
func TestReadmeNumbers(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range programs {
		seen[p.name] = true
	}
	for _, k := range kits {
		seen[k.name] = true
	}
	for card, n := range map[string]int{"tools": len(seen), "playbooks": len(tools.Skills("../../../skills"))} {
		b, err := os.ReadFile("../../../.github/assets/stat-" + card + ".svg")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), fmt.Sprintf(`aria-label="%d `, n)) {
			t.Errorf("osm has %d %s now: change stat-%s.svg, README.md and docs/tools.md", n, card, card)
		}
	}
}

// Every playbook is in one category of skills/README.md, and the labels there and on the README have the right numbers.
func TestPlaybookCategories(t *testing.T) {
	b, err := os.ReadFile("../../../skills/README.md")
	if err != nil {
		t.Fatal(err)
	}
	main, err := os.ReadFile("../../../.github/README.md")
	if err != nil {
		t.Fatal(err)
	}
	page := string(b)
	for _, s := range tools.Skills("../../../skills") {
		if n := strings.Count(page, "]("+s.Name+"/SKILL.md)"); n != 1 {
			t.Errorf("skills/README.md lists %s %d times: put it in one category", s.Name, n)
		}
	}
	for _, part := range strings.Split(page, "\n### ")[1:] {
		part, _, _ = strings.Cut(part, "\n## ")
		name, list, _ := strings.Cut(part, "\n")
		n := strings.Count(list, "/SKILL.md)")
		label := fmt.Sprintf(`alt="%s (%d)"`, name, n)
		if !strings.Contains(page, label) || !strings.Contains(string(main), label) || !strings.Contains(page, fmt.Sprintf("[**%s**](#%s) | %d |", name, strings.ToLower(strings.ReplaceAll(name, " ", "-")), n)) {
			t.Errorf("%s has %d playbooks now: change its labels in skills/README.md and .github/README.md", name, n)
		}
	}
}
