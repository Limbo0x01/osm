package main

import (
	"bufio"
	"cmp"
	"context"
	"debug/buildinfo"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"osm/internal/term"
	"osm/internal/tools"
)

// The programs osm works with: /tools shows them, /install-tools installs what is missing, /update-tools brings what osm
// can update to its newest version. The sandbox sees the host's programs, so installing means installing on the host.

type program struct {
	name     string
	mod, cmd string // a Go program: its module, and the package in it
	recon    bool   // /recon uses it
	use      string // how the model gets to it
}

var programs = []program{
	{"subfinder", "github.com/projectdiscovery/subfinder/v2", "/cmd/subfinder", true, "recon_lookup: subdomains"},
	{"bbot", "", "", true, "recon_lookup: subdomains"},
	{"amass", "github.com/owasp-amass/amass/v4", "/cmd/amass", true, "recon_lookup: subdomains"}, // v5 needs a server of its own
	{"naabu", "github.com/projectdiscovery/naabu/v2", "/cmd/naabu", true, "recon_ports: which ports are open"},
	{"nmap", "", "", true, "recon_ports: what runs on them; in commands"},
	{"openssl", "", "", true, "recon_probe: certificates; in commands"},
	{"curl", "", "", true, "http_request, recon_probe; in commands"},
	{"python3", "", "", true, "its own scripts, and the browser"},
	{browserName, "", "", true, "recon_probe: screenshots; crawl, prove_xss"},
	{"nuclei", "github.com/projectdiscovery/nuclei/v3", "/cmd/nuclei", false, "nuclei; in commands"},
	{"httpx", "github.com/projectdiscovery/httpx", "/cmd/httpx", false, "in commands"},
	{"ffuf", "github.com/ffuf/ffuf/v2", "", false, "in commands"},
	{"gobuster", "github.com/OJ/gobuster/v3", "", false, "in commands"},
	{"sqlmap", "", "", false, "in commands"},
	{"nc", "", "", false, "in commands"},
	{"jq", "", "", false, "in commands"},
	{"git", "", "", false, "in commands"},
}

const browserName = "chrome"

// packages: a system package where its name isn't the program's. The recipes' packages go by Debian's names.
var packages = map[string]map[string]string{
	"apt-get": {"nc": "netcat-openbsd", "libpcap": "libpcap-dev", "qemu-user": "qemu-user libc6-arm64-cross libc6-armhf-cross libc6-mips-cross"},
	"dnf": {"nc": "nmap-ncat", "libpcap": "libpcap-devel", "tshark": "wireshark-cli", "upx-ucl": "upx", "libimage-exiftool-perl": "perl-Image-ExifTool", "zbar-tools": "zbar",
		"qemu-system-x86": "qemu-system-x86-core", "imagemagick": "ImageMagick", "tesseract-ocr": "tesseract", "dnsutils": "bind-utils", "ffmpeg": "ffmpeg-free", "ruby-dev": "ruby-devel",
		"g++": "gcc-c++", "libssl-dev": "openssl-devel", "default-jdk-headless": "java-21-openjdk-devel", "xz-utils": "xz"},
	"pacman": {"nc": "openbsd-netcat", "python3": "python", "pipx": "python-pipx", "python3-pip": "python-pip", "tshark": "wireshark-cli", "upx-ucl": "upx", "libimage-exiftool-perl": "perl-image-exiftool",
		"zbar-tools": "zbar", "tesseract-ocr": "tesseract tesseract-data-eng", "dnsutils": "bind", "ruby-dev": "ruby", "g++": "gcc", "libssl-dev": "openssl", "default-jdk-headless": "jdk21-openjdk", "xz-utils": "xz"},
}

func (p program) path() string {
	if p.name == browserName {
		b, _ := tools.Browser()
		return b
	}
	path, _ := exec.LookPath(p.name)
	return path
}

// goBin is where osm installs Go programs.
func goBin() string {
	home, _ := os.UserHomeDir()
	gopath, _, _ := strings.Cut(os.Getenv("GOPATH"), string(os.PathListSeparator))
	return cmp.Or(os.Getenv("GOBIN"), filepath.Join(cmp.Or(gopath, filepath.Join(home, "go")), "bin"))
}

// findTools puts the folders tools get installed in at the end of $PATH: many a shell leaves them out.
func findTools() {
	home, _ := os.UserHomeDir()
	have := filepath.SplitList(os.Getenv("PATH"))
	for _, d := range []string{goBin(), filepath.Join(home, ".local/bin")} {
		if !slices.Contains(have, d) {
			have = append(have, d)
		}
	}
	os.Setenv("PATH", strings.Join(have, string(os.PathListSeparator)))
}

// missing: the programs that aren't installed.
func missing(onlyRecon bool) (out []string) {
	for _, p := range programs {
		if (p.recon || !onlyRecon) && p.path() == "" {
			out = append(out, p.name)
		}
	}
	return out
}

var majorRE = regexp.MustCompile(`/v\d+$`)

// built: the version of a Go program at path, and whether it is p's own module. A build by hand names no module.
func (p program) built(path string) (version string, own bool) {
	i, err := buildinfo.ReadFile(path)
	if err != nil {
		return "", false
	}
	return i.Main.Version, majorRE.ReplaceAllString(i.Main.Path, "") == majorRE.ReplaceAllString(p.mod, "")
}

var versionRE = regexp.MustCompile(`\d+\.\d+[\w.]*`)

func (p program) version(path string) string {
	if p.mod != "" {
		v, _ := p.built(path)
		return v
	}
	if p.name != "bbot" && p.name != "nmap" {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, _ := quiet(exec.CommandContext(ctx, path, "--version")).Output()
	return versionRE.FindString(string(out))
}

// toolbox does the work of /install-tools and /update-tools.
type toolbox struct {
	ctx context.Context
	ask bool // a terminal is there: sudo may ask for a password
	say func(st term.Style, s string)
	bad []string // what failed
	cmd string   // the same in a terminal, if not osm -install-tools
}

func (b *toolbox) fail(s string) { b.bad = append(b.bad, s); b.say(term.Red, "  ✗ "+s) }
func (b *toolbox) ok(s string)   { b.say(term.Green, "  ✓ "+s) }

// run runs an installer. It shows what it prints in a terminal; in the chat only the end of it, and only when it fails.
func (b *toolbox) run(env []string, name string, args ...string) error {
	cmd := exec.CommandContext(b.ctx, name, args...)
	var out tools.Capped
	if b.ask {
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stderr, os.Stderr
		cmd.Env = os.Environ()
	} else {
		quiet(cmd)
		cmd.Stdout, cmd.Stderr = &out, &out
	}
	cmd.Dir, cmd.Env = os.TempDir(), append(cmd.Env, env...) // not in a folder with a go.mod
	err := cmd.Run()
	if err != nil && b.ctx.Err() == nil {
		ls := strings.Split(strings.TrimSpace(out.String()), "\n")
		for _, l := range ls[max(0, len(ls)-6):] {
			b.say(term.Dim, "    "+term.Clean(term.Cut(l, 200)))
		}
	}
	return err
}

// system installs packages in one go: one password at most.
func (b *toolbox) system(names []string) bool {
	if len(names) == 0 {
		return true
	}
	how := map[string][]string{"apt-get": {"install", "-y"}, "dnf": {"install", "-y"}, "pacman": {"-S", "--needed", "--noconfirm"}}
	for _, m := range sortedKeys(how) {
		if _, err := exec.LookPath(m); err != nil {
			continue
		}
		args := append([]string{m}, how[m]...)
		for _, n := range names {
			args = append(args, strings.Fields(cmp.Or(packages[m][n], n))...)
		}
		if os.Geteuid() != 0 {
			args = append([]string{"sudo"}, args...)
		}
		line := strings.Join(args, " ")
		if !b.ask && args[0] == "sudo" {
			args = slices.Insert(args, 1, "-n")
		}
		b.say(term.Dim, "  "+line)
		if err := b.run(nil, args[0], args[1:]...); err != nil {
			if len(names) > 1 && b.ctx.Err() == nil && (args[0] != "sudo" || exec.Command("sudo", "-n", "true").Run() == nil) {
				all := true // one that this system doesn't have must not cost the others
				for _, n := range names {
					all = b.system([]string{n}) && all
				}
				return all
			}
			if b.ask {
				b.fail(strings.Join(names, ", ") + " didn't install: " + err.Error())
			} else {
				b.fail("system packages need your password. In a terminal: " + cmp.Or(b.cmd, "osm -install-tools") + "  (or: " + line + ")")
			}
			return false
		}
		b.ok(strings.Join(names, ", "))
		return true
	}
	b.fail("no apt, dnf or pacman here: install " + strings.Join(names, ", ") + " yourself")
	return false
}

func sortedKeys[V any](m map[string]V) (ks []string) {
	for k := range m {
		ks = append(ks, k)
	}
	slices.Sort(ks)
	return ks
}

// goInstall builds a Go program at version. Go checks what it downloads against its public checksum database.
func (b *toolbox) goInstall(p program, version string) {
	b.say(term.Dim, "  building "+p.name+" "+version+": the first time takes a few minutes")
	if err := b.run([]string{"GOTOOLCHAIN=auto", "GOFLAGS=", "GOBIN=" + goBin()}, "go", "install", p.mod+p.cmd+"@"+version); err != nil {
		b.fail(p.name + " didn't build: " + err.Error())
		return
	}
	v, _ := p.built(filepath.Join(goBin(), p.name))
	b.ok(strings.TrimSpace(p.name + " " + v))
	if first := p.path(); first != filepath.Join(goBin(), p.name) {
		b.say(term.Yellow, "  ! "+first+" comes first on your PATH, so that one is used")
	}
}

func has(name string) bool { _, err := exec.LookPath(name); return err == nil }

// pythonProgram installs one with a Python folder of its own.
func (b *toolbox) pythonProgram(name string) {
	b.say(term.Dim, "  installing "+name)
	err := errors.New("it needs uv or pipx")
	if has("uv") {
		err = b.run(nil, "uv", "tool", "install", "--python", "3.12", name)
	} else if has("pipx") {
		err = b.run(nil, "pipx", "install", name)
	}
	if err != nil {
		b.fail(name + " didn't install: " + err.Error())
	} else {
		b.ok(name)
	}
}

// installKits installs programs of CTF recipes: the system's packages first, because the others are built with some of them.
func (b *toolbox) installKits(names []string) {
	sys := needs(names)
	for _, k := range kits {
		if how, what, _ := strings.Cut(k.from, " "); how == "system" && slices.Contains(names, k.name) && !slices.Contains(sys, what) {
			sys = append(sys, what)
		}
	}
	b.system(sys)
	var piped []string
	for _, k := range kits {
		how, what, _ := strings.Cut(k.from, " ")
		if !slices.Contains(names, k.name) || b.ctx.Err() != nil {
			continue
		}
		if (how == "python" || slices.Contains([]string{"ctf-python", "ctf-torch", "jwt_tool"}, k.name)) && !has("uv") {
			if err := b.pip("uv"); err != nil {
				b.fail(k.name + " needs uv: " + err.Error())
				continue
			}
		}
		switch how {
		case "home":
			b.makeHome(k.name)
		case "python":
			b.pythonProgram(what)
		case "pip": // scripts import it
			if slices.Contains(piped, what) { // two programs of one package
				continue
			}
			piped = append(piped, what)
			if err := b.pip(what); err != nil {
				b.fail(k.name + " didn't install: " + err.Error())
			} else {
				b.ok(k.name)
			}
		case "go":
			b.goInstall(program{name: k.name, mod: what}, "latest")
		}
	}
}

// pip installs for the user's own python3. what: packages; capstone stays below 6, which breaks binwalk.
func (b *toolbox) pip(what string) error {
	return b.run(nil, "python3", append([]string{"-m", "pip", "install", "--user", "--break-system-packages"}, strings.Fields(what)...)...)
}

// install installs the named programs, over what is there if named one by one.
func (b *toolbox) install(names []string) error {
	var sys []string
	want := func(n string) bool { return slices.Contains(names, n) }
	for _, p := range programs {
		if want(p.name) && p.mod == "" && p.name != "bbot" && p.name != browserName {
			sys = append(sys, p.name)
		}
	}
	if want("naabu") { // it is built against libpcap, in C
		if _, err := os.Stat("/usr/include/pcap.h"); err != nil {
			sys = append(sys, "libpcap")
		}
		if !has("cc") && !has("gcc") {
			sys = append(sys, "gcc")
		}
	}
	if want("bbot") && !has("uv") && !has("pipx") {
		sys = append(sys, "pipx")
	}
	b.system(sys)
	for _, p := range programs {
		if b.ctx.Err() != nil {
			return errors.New("stopped")
		}
		switch {
		case !want(p.name):
		case p.mod != "" && !has("go"):
			b.fail(p.name + " needs Go: https://go.dev/dl/")
		case p.mod != "":
			b.goInstall(p, "latest")
		case p.name == "bbot":
			b.pythonProgram("bbot")
		case p.name == browserName:
			b.fail("Chrome or Chromium: install it yourself, https://www.google.com/chrome (Ubuntu's snap package can't run in the sandbox)")
		}
	}
	b.installKits(names)
	if b.ctx.Err() != nil {
		return errors.New("stopped")
	}
	if len(b.bad) > 0 {
		return errors.New("not everything was installed. The same command tries these again:\n  " + strings.Join(b.bad, "\n  "))
	}
	return nil
}

// update brings installed programs to their newest version. What was installed another way than osm's stays as it is.
func (b *toolbox) update() error {
	var sys []string
	for _, p := range programs {
		path := p.path()
		if b.ctx.Err() != nil {
			return errors.New("stopped")
		}
		if path == "" {
			continue
		}
		real, _ := filepath.EvalSymlinks(path)
		switch {
		case p.name == "bbot":
			var err error
			switch before := p.version(path); {
			case strings.Contains(real, "/uv/tools/"):
				err = b.run(nil, "uv", "tool", "upgrade", "bbot")
				b.changed(p, before, err)
			case strings.Contains(real, "/pipx/"):
				err = b.run(nil, "pipx", "upgrade", "bbot")
				b.changed(p, before, err)
			default:
				b.say(term.Dim, "  - bbot: installed another way ("+path+"), left as it is")
			}
		case p.mod == "":
			sys = append(sys, p.name)
		default:
			have, own := p.built(path)
			if filepath.Dir(path) != goBin() || !own {
				b.say(term.Dim, "  - "+p.name+": installed another way ("+path+"), left as it is. /install-tools "+p.name+" puts osm's in "+goBin())
				continue
			}
			cmd := quiet(exec.CommandContext(b.ctx, "go", "list", "-m", "-f", "{{.Version}}", p.mod+"@latest"))
			cmd.Dir, cmd.Env = os.TempDir(), append(cmd.Env, "GOTOOLCHAIN=auto", "GOFLAGS=")
			out, err := cmd.Output()
			newest := strings.TrimSpace(string(out))
			switch {
			case err != nil || newest == "":
				b.fail(p.name + ": can't ask for its newest version")
			case newest == have:
				b.ok(p.name + " " + have + " is the newest")
			default:
				b.say(term.Dim, "  "+p.name+" "+have+" -> "+newest)
				b.goInstall(p, newest)
			}
		}
	}
	if len(sys) > 0 {
		b.say(term.Dim, "  - "+strings.Join(sys, ", ")+": your system's updates bring these")
	}
	if len(b.bad) > 0 {
		return errors.New("not everything was updated, see above. What failed stays at its old version")
	}
	return nil
}

func (b *toolbox) changed(p program, before string, err error) {
	switch after := p.version(p.path()); {
	case err != nil:
		b.fail(p.name + ": " + err.Error())
	case after == before:
		b.ok(p.name + " " + before + " is the newest")
	default:
		b.ok(p.name + " " + before + " -> " + after)
	}
}

// wanted: which programs an argument means: none = what recon misses, all = everything missing, or names.
func wanted(arg string) (names []string, err error) {
	switch arg {
	case "":
		return missing(true), nil
	case "all":
		return missing(false), nil
	}
	for _, n := range strings.Fields(strings.ReplaceAll(arg, ",", " ")) {
		if !slices.Contains(known(), n) {
			return nil, fmt.Errorf("osm can't install %q: /tools lists what it knows", n)
		}
		names = append(names, n)
	}
	return names, nil
}

// toolsMain is osm -install-tools [all | NAME...], osm -ctf-tools [CATEGORY...] ("ctf" before them) and osm -update-tools.
func toolsMain(update bool, arg string) int {
	b := &toolbox{ctx: context.Background(), ask: true, say: func(_ term.Style, s string) { fmt.Println(s) }}
	var err error
	if update {
		err = b.update()
	} else if name, folder, _ := strings.Cut(arg, " "); name == "exploitdb" {
		home, _ := os.UserHomeDir()
		b.say(term.Plain, exploitSize)
		err = b.exploits(home, folder)
	} else {
		var names []string
		if name == "ctf" {
			home, _ := os.UserHomeDir()
			in := bufio.NewScanner(os.Stdin)
			names, err = ctfChoose(home, folder, b.say, func(q string) (string, bool) { fmt.Print(q); ok := in.Scan(); return strings.TrimSpace(in.Text()), ok })
			if err == nil && len(names) == 0 {
				return 0
			}
		} else if names, err = wanted(arg); err == nil && len(names) == 0 {
			fmt.Println("nothing is missing")
			return 0
		}
		if err == nil {
			err = b.install(names)
		}
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "osm: %v\n", err)
		return 2
	}
	return 0
}

// installTools is /install-tools, /ctf-tools ("ctf" and the categories) and /update-tools.
func (c *chat) installTools(update bool, arg string) {
	name, folder, _ := strings.Cut(arg, " ")
	exploits := name == "exploitdb" && !update
	if exploits {
		if c.say(term.Plain, exploitSize); folder == "" {
			var ok bool
			if folder, ok = c.ask("a folder for it (Enter: ~/.osm, Esc: don't): ", false); !ok {
				return
			}
		}
		arg = ""
	}
	var names []string
	var err error
	switch {
	case exploits:
		names = []string{name}
	case name == "ctf" && !update:
		names, err = ctfChoose(c.o.Home, folder, c.say, func(q string) (string, bool) { return c.ask(q, false) })
		if err == nil && len(names) == 0 {
			return
		}
	default:
		names, err = wanted(arg)
	}
	if err != nil && !update {
		c.say(term.Red, err.Error())
		return
	}
	if !update && len(names) == 0 {
		c.say(term.Green, "nothing is missing. /tools shows what you have, /update-tools updates it")
		return
	}
	if !update {
		c.say(term.Plain, "installing "+strings.Join(names, ", "))
	}
	ctx, cancel := context.WithCancel(c.life)
	defer cancel()
	c.mu.Lock()
	c.phase, c.step = map[bool]string{true: "updating tools", false: "installing tools"}[update], 0
	c.mu.Unlock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		b := &toolbox{ctx: ctx, say: c.say}
		if name == "ctf" {
			b.cmd = "osm -ctf-tools"
		}
		if update {
			err = b.update()
		} else if exploits {
			err = b.exploits(c.o.Home, folder)
		} else {
			err = b.install(names)
		}
	}()
	c.wait(cancel, done)
	c.mu.Lock()
	c.phase = ""
	c.mu.Unlock()
	if err != nil {
		c.say(term.Red, err.Error())
	} else {
		c.say(term.Green, "done: usable at once")
	}
}

// showTools is /tools.
func (c *chat) showTools() {
	paths, versions := make([]string, len(programs)), make([]string, len(programs))
	var wg sync.WaitGroup
	for i, p := range programs {
		if paths[i] = p.path(); paths[i] != "" {
			wg.Add(1)
			go func() { defer wg.Done(); versions[i] = p.version(paths[i]) }()
		}
	}
	wg.Wait()
	for _, recon := range []bool{true, false} {
		c.say(term.Cyan, map[bool]string{true: "Programs for recon", false: "Other programs"}[recon])
		for i, p := range programs {
			if p.recon != recon {
				continue
			}
			mark, st, v := "✓", term.Green, versions[i]
			if paths[i] == "" {
				mark, st, v = "✗", term.Yellow, "missing"
			}
			c.say(st, term.Cut(fmt.Sprintf("  %s %-10s %-10s %s", mark, p.name, v, p.use), c.o.Width()))
		}
	}
	c.say(term.Cyan, "Programs for CTFs, networks, logs and code, each with a tested recipe")
	var have []string
	absent := kitsMissing(c.o.Home)
	for _, k := range kits {
		if !slices.Contains(absent, k.name) {
			have = append(have, k.name)
		}
	}
	c.say(term.Green, term.Cut("  ✓ "+cmp.Or(strings.Join(have, " "), "none"), c.o.Width()))
	if len(absent) > 0 {
		c.say(term.Yellow, term.Cut("  ✗ "+strings.Join(absent, " ")+": /ctf-tools, or with network, blue or code", c.o.Width()))
	}
	c.say(term.Cyan, "osm's own tools, which the model calls")
	c.say(term.Plain, "  always     run_shell, http_request")
	c.say(term.Plain, "  accounts   request_as, prove_access, prove_change, crawl: with test accounts (/accounts)")
	for _, g := range tools.Groups() {
		c.say(term.Plain, fmt.Sprintf("  %-10s %s", g[0], g[1]))
	}
	c.say(term.Dim, "The model loads a group when it needs one. Its commands run in the sandbox and reach only the scope, so subfinder, bbot and amass work through /recon alone.")
	var servers []string
	for _, s := range c.extra.Servers() {
		servers = append(servers, s.Name)
	}
	if len(servers) > 0 {
		c.say(term.Plain, "  mcp        "+strings.Join(servers, ", ")+" (/mcp)")
	}
	c.say(term.Cyan, "A library of known bugs, offline: the model's knowledge tool looks in it")
	for _, l := range [][3]string{{"CVEDeck", c.extra.CVEDeck, "which CVEs fit a version. Get it: https://github.com/HACKER2025998/cvedeck"}, {"exploitdb", c.extra.ExploitDB, "the code of 47,000 exploits. Get it: /install-tools exploitdb [FOLDER]"}} {
		if use, get, _ := strings.Cut(l[2], ". Get it: "); l[1] != "" && exists(l[1]) {
			c.say(term.Green, fmt.Sprintf("  ✓ %-10s %s", l[0], use))
		} else {
			c.say(term.Yellow, fmt.Sprintf("  ✗ %-10s %s: %s", l[0], use, get))
		}
	}
	if ms := missing(false); len(ms) > 0 {
		c.say(term.Yellow, "missing: "+strings.Join(ms, ", ")+". /install-tools installs what recon needs, /install-tools all everything")
	}
}
