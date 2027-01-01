package main

import (
	"archive/zip"
	"bytes"
	"cmp"
	"crypto/sha256"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"osm/internal/term"
)

// /ctf-tools: every program of the recipes in kits, by category. What no package manager brings is built here, each in a folder of its own
// in ~/tools with a short script in ~/.local/bin: no root, and the sandbox finds it (programFolders, looseTools).

var ctfKinds = []string{"pwn", "reverse", "crypto", "web", "forensics", "misc", "malware", "osint", "ai-ml"}

// workKinds: categories that aren't for CTFs, with their playbooks. Only by name: /ctf-tools alone doesn't install them.
var workKinds = map[string]string{"network": "active-directory lateral-movement ad-certificates network-services voip",
	"blue": "detection-rules log-hunting malware-triage packet-capture", "code": "source-review"}

func inKind(books, kind string) bool {
	for _, b := range strings.Fields(books) {
		if b == "ctf-"+kind || slices.Contains(strings.Fields(workKinds[kind]), b) {
			return true
		}
	}
	return false
}

// ctfAlso: programs of osm's other list that a category needs too.
var ctfAlso = map[string]string{"web": "ffuf sqlmap curl jq", "forensics": "nmap curl jq", "osint": "nmap curl"}

// home programs: how each is made in dir, its folder in ~/tools. big: its size, for those that are asked for on their own.
// Every download is pinned, by its hash or its commit: it runs on the user's machine.
var homeTools = map[string]struct {
	big  string
	make func(b *toolbox, dir string) error
}{
	"one_gadget":    {"", gem("one_gadget", "1.10.0")},
	"seccomp-tools": {"", gem("seccomp-tools", "1.7.1")},
	"zsteg":         {"", gem("zsteg", "0.2.14")},
	"pwndbg": {"", func(b *toolbox, dir string) error {
		return errors.Join(b.unpack(dir, "https://github.com/pwndbg/pwndbg/releases/download/2026.10.28/pwndbg_2026.10.28_"+arch("x86_64", "arm64")+"-portable.tar.xz",
			arch("17049a23ba8cbcf4780c4bc9b4aeb519f2801ceabe7304b55d3d622acca03b8c", "e9be66991de166f6f48b7a63ebb7d43092891c9a65f3a62e436957e7a85002b3")), b.starter("pwndbg", filepath.Join(dir, "bin/pwndbg")))
	}},
	"ghidra": {"570 MB", func(b *toolbox, dir string) error { // 12.2 needs Java 25; Debian and Ubuntu bring 21
		return b.unpack(dir, "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.1.4_build/ghidra_12.1.4_PUBLIC_20260921.zip",
			"ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db")
	}},
	"jadx": {"", func(b *toolbox, dir string) error {
		return errors.Join(b.unpack(dir, "https://github.com/skylot/jadx/releases/download/v1.5.7/jadx-1.5.7.zip",
			"1755e4242ade71a077438723689f404079592ec7764a3a0572f98fef94ebcbf3"), b.starter("jadx", filepath.Join(dir, "bin/jadx")))
	}},
	"ysoserial": {"", func(b *toolbox, dir string) error { // its project publishes no hash: this is the one of the file on 2026-12-31
		return b.fetch("https://github.com/frohoff/ysoserial/releases/download/v0.0.6/ysoserial-all.jar",
			"2c9bddd6a1a4ec66c1078ea97dacb61eb66d1c41aec7b6d21e3c72214ce170f1", filepath.Join(dir, "ysoserial-all.jar"))
	}},
	"ilspycmd": {"", func(b *toolbox, dir string) error { // 10 and later need a newer .NET than most systems have
		return first(b.run(nil, "dotnet", "tool", "install", "ilspycmd", "--version", "9.1.0.7988", "--tool-path", dir),
			func() error { return b.starter("ilspycmd", filepath.Join(dir, "ilspycmd")) })
	}},
	"pycdc": {"", func(b *toolbox, dir string) error {
		return first(b.clone(dir, "https://github.com/zrax/pycdc", "b4289760970dbc399684f1e155ec6d1ea1cc787e"),
			func() error { return b.run(nil, "cmake", "-S", dir, "-B", dir, "-DCMAKE_BUILD_TYPE=Release") },
			func() error { return b.run(nil, "cmake", "--build", dir, "--target", "pycdc", "-j4") },
			func() error { return b.starter("pycdc", filepath.Join(dir, "pycdc")) })
	}},
	"pyinstxtractor":       {"", clone("https://github.com/extremecoders-re/pyinstxtractor", "815d31cf26bc71e62f851b2e549452e7b7c9dd98")},
	"crypto-attacks":       {"", clone("https://github.com/jvdsn/crypto-attacks", "d42a3df980bf029f682f218fa2893ed2d6af98d8")},
	"PayloadsAllTheThings": {"", clone("https://github.com/swisskyrepo/PayloadsAllTheThings", "312b98eca820b031c679500d85619321c10f7bf5")},
	"SecLists":             {"over 1 GB", clone("https://github.com/danielmiessler/SecLists", "cb528684b00d838079054b00e7f79b0843d4433a")},
	"jwt_tool": {"", func(b *toolbox, dir string) error {
		return first(b.clone(dir, "https://github.com/ticarpi/jwt_tool", "3bc7407cf2222d6a821dcc19c776e5a1b1cb9a9b"),
			func() error {
				return b.venv(filepath.Join(dir, ".venv"), nil, "-r", filepath.Join(dir, "requirements.txt"))
			},
			func() error {
				return b.starter("jwt_tool", filepath.Join(dir, ".venv/bin/python"), filepath.Join(dir, "jwt_tool.py"))
			})
	}},
	"sage": {"1 GB, 5 GB unpacked", func(b *toolbox, dir string) error { // Ubuntu has no package for it since 24.04
		mamba, root := filepath.Join(dir, "micromamba"), filepath.Join(dir, "root")
		defer os.RemoveAll(root) // the packages as they came
		return first(b.fetch("https://github.com/mamba-org/micromamba-releases/releases/download/2.10.0-1/micromamba-"+arch("linux-64", "linux-aarch64"),
			arch("73ffc9f5294c552c6abf3c647a014e3076a19e6dccd01286302e923a1cba9d1d", "5f052d6b83c48b49cadd4a1819600835e8d9d33052879a9b68c9880de90e4b07"), mamba),
			func() error { return os.Chmod(mamba, 0o755) },
			func() error {
				return b.run(nil, mamba, "create", "-y", "--no-rc", "-r", root, "-p", filepath.Join(dir, "env"), "-c", "conda-forge", "--override-channels", "sage=10.10")
			},
			func() error {
				return b.starter("PATH="+filepath.Join(dir, "env/bin")+":$PATH", "sage", filepath.Join(dir, "env/bin/sage"))
			})
	}},
	"ctf-python": {"", func(b *toolbox, dir string) error {
		lock := filepath.Join(dir, "requirements.txt")
		return first(os.WriteFile(lock, []byte(ctfPythonLock), 0o644),
			func() error { return b.venv(dir, nil, "--require-hashes", "-r", lock) },
			func() error { return b.starter("ctf-python", filepath.Join(dir, "bin/python")) })
	}},
	"ctf-torch": {"about 1 GB unpacked", func(b *toolbox, dir string) error {
		return first(b.venv(dir, []string{"UV_TORCH_BACKEND=cpu"}, "--exclude-newer", "2026-12-31", "torch", "transformers", "safetensors", "scikit-learn", "scipy", "Pillow", "numpy"),
			func() error { return b.starter("ctf-torch", filepath.Join(dir, "bin/python")) })
	}},
}

// ctfPythonLock: the libraries of ctf-python with the hashes of their files. To renew it, see the head of ctf-python.in.
//
//go:embed ctf-python.lock
var ctfPythonLock string

func arch(amd64, arm64 string) string {
	if runtime.GOARCH == "arm64" {
		return arm64
	}
	return amd64
}

// first runs the steps until one fails; the first is done already.
func first(err error, steps ...func() error) error {
	for _, s := range steps {
		if err != nil {
			return err
		}
		err = s()
	}
	return err
}

func gem(name, version string) func(*toolbox, string) error {
	return func(b *toolbox, dir string) error {
		return first(b.run(nil, "gem", "install", "--no-document", "--install-dir", dir, "--version", version, name),
			func() error {
				return b.starter("GEM_HOME="+dir, "GEM_PATH="+dir, name, filepath.Join(dir, "bin", name))
			})
	}
}

func clone(url, commit string) func(*toolbox, string) error {
	return func(b *toolbox, dir string) error { return b.clone(dir, url, commit) }
}

// clone gets one commit, and nothing of the history.
func (b *toolbox) clone(dir, url, commit string) error {
	return first(b.run(nil, "git", "init", "-q", dir),
		func() error { return b.run(nil, "git", "-C", dir, "fetch", "-q", "--depth", "1", url, commit) },
		func() error {
			return b.run(nil, "git", "-C", dir, "-c", "advice.detachedHead=false", "checkout", "-q", commit)
		})
}

// venv makes a folder with a Python and these packages.
func (b *toolbox) venv(dir string, env []string, args ...string) error {
	return first(b.run(nil, "uv", "venv", "-q", "--allow-existing", "--python", "3.12", dir),
		func() error {
			return b.run(env, "uv", append([]string{"pip", "install", "--python", filepath.Join(dir, "bin/python")}, args...)...)
		})
}

// starter writes a script into ~/.local/bin. words: variables for it (K=V), its name, and the command.
func (b *toolbox) starter(words ...string) error {
	env := ""
	for len(words) > 0 && strings.Contains(words[0], "=") {
		k, v, _ := strings.Cut(words[0], "=")
		env += k + `="` + v + `" `
		words = words[1:]
	}
	for _, p := range words[1:] {
		if !exists(p) {
			return errors.New("it brought no " + p)
		}
	}
	home, _ := os.UserHomeDir()
	to := filepath.Join(home, ".local/bin", words[0])
	if old, err := os.ReadFile(to); err == nil && !bytes.Contains(old, []byte(starterMark)) {
		return fmt.Errorf("%s is there and not from osm: it stays as it is", to)
	}
	if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
		return err
	}
	return os.WriteFile(to, []byte("#!/bin/sh\n"+starterMark+"\n"+env+"exec '"+strings.Join(words[1:], "' '")+"' \"$@\"\n"), 0o755)
}

const starterMark = "# made by osm: /ctf-tools"

// fetch gets a file with this SHA-256, or none. A network that fails for a moment gets two more tries.
func (b *toolbox) fetch(url, sum, to string) (err error) {
	for try := range 3 {
		if try > 0 {
			b.say(term.Dim, "  once more: "+err.Error())
			select {
			case <-b.ctx.Done():
				return b.ctx.Err()
			case <-time.After(time.Duration(try) * retryWait):
			}
		}
		if err = b.fetchOnce(url, sum, to); err == nil || errors.Is(err, errOtherFile) {
			break
		}
	}
	return err
}

var (
	errOtherFile = errors.New("what came isn't the file osm knows (its SHA-256 differs)")
	retryWait    = 5 * time.Second
)

func (b *toolbox) fetchOnce(url, sum, to string) error {
	req, err := http.NewRequestWithContext(b.ctx, "GET", url, nil)
	if err != nil {
		return err
	}
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answers %s", req.URL.Host, r.Status)
	}
	f, err := os.Create(to)
	if err != nil {
		return err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(f, h), r.Body)
	if err = errors.Join(err, f.Close()); err == nil && fmt.Sprintf("%x", h.Sum(nil)) != sum {
		err = errOtherFile
	}
	if err != nil {
		os.Remove(to)
	}
	return err
}

// unpack gets an archive and puts what is in it into dir, without the one folder around it.
func (b *toolbox) unpack(dir, url, sum string) error {
	at := filepath.Join(dir, ".archive")
	defer os.Remove(at)
	if err := b.fetch(url, sum, at); err != nil {
		return err
	}
	if !strings.HasSuffix(url, ".zip") {
		out := filepath.Join(dir, ".out")
		defer os.RemoveAll(out)
		if err := first(os.Mkdir(out, 0o755), func() error { return b.run(nil, "tar", "-xJf", at, "-C", out) }); err != nil {
			return err
		}
		from := out
		ls, err := os.ReadDir(from)
		if err == nil && len(ls) == 1 && ls[0].IsDir() {
			from = filepath.Join(out, ls[0].Name())
			ls, err = os.ReadDir(from)
		}
		for _, l := range ls {
			err = errors.Join(err, os.Rename(filepath.Join(from, l.Name()), filepath.Join(dir, l.Name())))
		}
		return err
	}
	z, err := zip.OpenReader(at)
	if err != nil {
		return err
	}
	defer z.Close()
	var in fs.FS = z
	if ls, err := fs.ReadDir(z, "."); err != nil {
		return err
	} else if len(ls) == 1 && ls[0].IsDir() {
		if in, err = fs.Sub(z, ls[0].Name()); err != nil {
			return err
		}
	}
	return os.CopyFS(dir, in)
}

// makeHome builds one of homeTools. A folder of that name that osm didn't make stays; one that didn't get finished goes.
func (b *toolbox) makeHome(name string) {
	home, _ := os.UserHomeDir()
	dir := filepath.Join(home, "tools", name)
	mark := filepath.Join(dir, ".made-by-osm")
	if exists(dir) && !exists(mark) {
		b.fail(name + ": " + dir + " is there and not from osm: it stays as it is")
		return
	}
	b.say(term.Dim, "  installing "+name+" in "+dir)
	err := first(os.RemoveAll(dir),
		func() error { return os.MkdirAll(dir, 0o755) },
		func() error { return homeTools[name].make(b, dir) },
		func() error { return os.WriteFile(mark, nil, 0o644) })
	if err != nil {
		os.RemoveAll(dir)
		b.fail(name + " didn't install: " + err.Error())
		return
	}
	b.ok(name)
}

// needs: what must be on the machine before these can be installed, as Debian names it, less what is there.
func needs(names []string) (out []string) {
	add := func(there bool, pkg string) {
		if !there && !slices.Contains(out, pkg) {
			out = append(out, pkg)
		}
	}
	for _, k := range kits {
		if !slices.Contains(names, k.name) {
			continue
		}
		how, _, _ := strings.Cut(k.from, " ")
		if how == "python" || slices.Contains([]string{"ctf-python", "ctf-torch", "jwt_tool"}, k.name) {
			add(has("uv") || exec.Command("python3", "-m", "pip", "--version").Run() == nil, "python3-pip")
		}
		if how == "pip" {
			add(exec.Command("python3", "-m", "pip", "--version").Run() == nil, "python3-pip")
		}
		switch k.name {
		case "one_gadget", "zsteg", "seccomp-tools":
			add(has("gem"), "ruby")
			add(has("ruby") && exec.Command("ruby", "-e", `exit File.exist?(RbConfig::CONFIG["rubyhdrdir"] + "/ruby.h")`).Run() == nil, "ruby-dev")
			add(has("make"), "make")
			add(has("gcc"), "gcc")
		case "ghidra", "jadx", "ysoserial":
			home, _ := os.UserHomeDir()
			add(has("java") && (k.name != "ghidra" || jdk(home) != ""), "default-jdk-headless")
		case "ilspycmd":
			add(has("dotnet"), "dotnet-sdk-8.0")
		case "ctf-python": // hashpumpy is built here, against OpenSSL
			add(has("g++"), "g++")
			add(exists("/usr/include/openssl/evp.h"), "libssl-dev")
		case "pycdc":
			add(has("cmake"), "cmake")
			add(has("make"), "make")
			add(has("g++"), "g++")
		case "pwndbg":
			add(has("xz"), "xz-utils")
		}
		if homeTools[k.name].make != nil || k.name == "RsaCtfTool" {
			add(has("git"), "git")
		}
	}
	return out
}

// ctfPlan: what the categories in arg (none: all) hold, as lines to show, and what of it is missing; the big ones apart.
func ctfPlan(home, arg string) (lines []string, small, big []string, err error) {
	kinds := strings.Fields(strings.ReplaceAll(strings.ToLower(arg), ",", " "))
	for i, k := range kinds {
		if kinds[i] = strings.TrimPrefix(k, "ctf-"); !slices.Contains(ctfKinds, kinds[i]) && workKinds[kinds[i]] == "" {
			return nil, nil, nil, fmt.Errorf("no category %q: %s", k, strings.Join(append(slices.Clone(ctfKinds), sortedKeys(workKinds)...), ", "))
		}
	}
	if len(kinds) == 0 {
		kinds = ctfKinds
	}
	absent := append(kitsMissing(home), missing(false)...)
	for _, kind := range kinds {
		names := strings.Fields(ctfAlso[kind])
		for _, k := range kits {
			if inKind(k.books, kind) {
				names = append(names, k.name)
			}
		}
		slices.SortStableFunc(names, func(a, b string) int { return cmp.Compare(strings.ToLower(a), strings.ToLower(b)) })
		var have, not []string
		for _, n := range names {
			if !slices.Contains(absent, n) {
				have = append(have, n)
				continue
			}
			not = append(not, n)
			if homeTools[n].big != "" && !slices.Contains(big, n) {
				big = append(big, n)
			} else if homeTools[n].big == "" && !slices.Contains(small, n) {
				small = append(small, n)
			}
		}
		line := fmt.Sprintf("  %-10s ✓ %s", kind, cmp.Or(strings.Join(have, " "), "none"))
		if len(not) > 0 {
			line += "\n  " + strings.Repeat(" ", 10) + " ✗ " + strings.Join(not, " ")
		}
		lines = append(lines, line)
	}
	return lines, small, big, nil
}

// ctfChoose shows the plan and asks what of it to install. ask: the answer to a question, false for a no.
func ctfChoose(home, arg string, say func(term.Style, string), ask func(string) (string, bool)) (names []string, err error) {
	lines, small, big, err := ctfPlan(home, arg)
	if err != nil {
		return nil, err
	}
	say(term.Cyan, "Programs for CTFs, by category")
	for _, l := range lines {
		have, not, _ := strings.Cut(l, "\n")
		if say(term.Green, have); not != "" {
			say(term.Yellow, not)
		}
	}
	yes := func(q string, enter bool) bool {
		a, ok := ask(q)
		return ok && (a == "" && enter || strings.HasPrefix(strings.ToLower(a), "y"))
	}
	if len(small) > 0 && yes(fmt.Sprintf("install the %d missing ones (%s)? [Y/n] ", len(small), "some download 100 MB and more"), true) {
		names = small
	}
	for _, n := range big {
		if yes("also "+n+", "+homeTools[n].big+"? [y/N] ", false) {
			names = append(names, n)
		}
	}
	if len(small)+len(big) == 0 {
		say(term.Green, "nothing is missing. The model gets the command of each when a challenge needs it")
	}
	return names, nil
}
