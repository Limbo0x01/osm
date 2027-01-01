// Package tools runs the model's tool calls: run_shell and http_request inside a bubblewrap jail, scope-checked
// first. Output strings follow ../ctf/env.py, which the model trained on.
package tools

import (
	"bytes"
	"cmp"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"osm/internal/evidence"
	"osm/internal/recon"
	"osm/internal/scope"
)

// Schemas: CTF_TOOLS from ../osm/agent_tools.py, byte for byte (json.dumps), minus search_kb (no RAG for now).
// The model learned these strings.
var Schemas = json.RawMessage(`[{"type": "function", "function": {"name": "run_shell", "description": "Run a bash command in the challenge box (working dir /chal) and return its output", "parameters": {"type": "object", "properties": {"command": {"type": "string", "description": "the full command line"}}, "required": ["command"]}}}, {"type": "function", "function": {"name": "http_request", "description": "Send an HTTP request from the challenge box and return status, headers and body", "parameters": {"type": "object", "properties": {"method": {"type": "string", "description": "GET, POST, PUT, ..."}, "url": {"type": "string", "description": "full URL"}, "body": {"type": "string", "description": "request body (form-encoded for POST), may be empty"}}, "required": ["method", "url", "body"]}}}]`)

// Schema is the tools this job can use, in the trained wording: http_request only when the box has network (on a
// file job it can only fail, and its schema costs tokens every step), and the box's real working dir in place of
// the trained "/chal" (the model otherwise looks in /chal, finds nothing, and reports the folder empty).
func (t *Tools) Schema() json.RawMessage {
	var all []json.RawMessage
	json.Unmarshal(Schemas, &all) // raw elements keep the trained bytes
	if !t.Box.Net {
		all = all[:1] // run_shell
	}
	parts := make([]string, len(all))
	for i, r := range all {
		parts[i] = string(r)
	}
	if t.Extra != nil {
		parts = append(parts, t.extraSchemas()...)
	}
	dir, _ := json.Marshal(t.Box.Dir)
	s := "[" + strings.Join(parts, ", ") + "]"
	s = strings.Replace(s, "(working dir /chal)", "(working dir "+string(dir[1:len(dir)-1])+")", 1)
	if sec := int(t.Box.Timeout.Seconds()); sec > 0 { // told only afterwards, one benchmark run in 13 lost that time
		s = strings.Replace(s, "return its output", fmt.Sprintf("return its output. It is killed after %d s: before a loop over many requests time one, and send slow ones side by side (xargs -P 8)", sec), 1)
	}
	return json.RawMessage(s)
}

const MaxOut = 3000 // chars of tool output the model sees (ctf/env.py)

// Box is the jail: every folder read-only except Dir (the challenge, also the cwd), Home and a private /tmp.
// Net=false also cuts the network (file challenges); Net=true gives it one that reaches only Scope (netjail.go).
// Hide masks paths inside the jail: your home (keys, configs, stored solves a known flag could be read back from),
// other disks, the session's agent sockets. Show re-exposes folders inside them read-only (tools on $PATH). The
// environment starts empty: exported API keys and SSH_AUTH_SOCK don't reach a command.
// shortcut: the rest of the host filesystem stays readable (ro-bind /, as in qwen_agent.py; the trained helpers
// bf/xorbrute live in ~/.local/bin), so other flag copies on disk or a web challenge's server files served from
// this host are visible. The eval path runs in ctf/env.py's docker box instead; upgrade to a minimal rootfs.
type Box struct {
	Dir, Home string
	Hide      []string
	Scratch   []string // folders of programs that must be able to write there: empty ones
	Show      []string
	Env       []string // "K=V" set in the jail besides the basics
	Spill     string   // where an output longer than MaxOut is saved whole (inside Home, so later calls read it); "" = dropped
	Fixed     bool     // nothing can write to Dir
	Net       bool
	Scope     scope.Scope // what Net reaches; Tools fills it in from its own
	Timeout   time.Duration
	Names     []string          // names under the scope's *.domains to make reachable
	Headers   map[string]string // the program's: every request carries them
	Rate      int               // new connections a second at most; 0 = no limit
	Back      []netip.Prefix    // hosts there get answers from a server in the jail, which can't connect to them itself
	Deny      int               // a port on this machine the jail never reaches: a proxy there would lead out of the scope
	Max       int               // chars of an output the model sees; 0 = MaxOut
	Whole     func(string)      // gets a command's output before it is cut
	Trace     string            // folder for the traces of curl in this one command (filtered.go); "" = none
}

// JailWorks: bubblewrap with user and network namespaces (Ubuntu 24.04 needs the AppArmor rule agent/setup.sh
// adds) and prlimit are usable.
func JailWorks() bool {
	if _, err := exec.LookPath("prlimit"); err != nil {
		return false
	}
	return exec.Command("bwrap", "--ro-bind", "/", "/", "--unshare-net", "true").Run() == nil
}

// Capped keeps the first 8 MiB of output, or most, and counts the rest, so a runaway command can't fill memory.
type Capped struct {
	b    []byte
	lost int
	most int
}

func (c *Capped) Write(p []byte) (int, error) {
	room := cmp.Or(c.most, 8<<20) - len(c.b)
	if room >= len(p) {
		c.b = append(c.b, p...)
	} else {
		c.b, c.lost = append(c.b, p[:max(room, 0)]...), c.lost+len(p)-max(room, 0)
	}
	return len(p), nil
}

// String is what was kept, as valid UTF-8.
func (c *Capped) String() string { return strings.ToValidUTF8(string(c.b), "\uFFFD") }

type liveKey struct{}

// WithLive makes Box.Run stream a command's output while it runs (the chat's live view): start opens a writer
// when the process starts (after any approval), gets the output as it comes, and is closed when it ends. The
// call's context carries it, so parallel calls each get their own. The writer must not fail.
func WithLive(ctx context.Context, start func() io.WriteCloser) context.Context {
	return context.WithValue(ctx, liveKey{}, start)
}

// Run executes argv in the jail and returns its combined output the way ctf/env.py formats it, and its exit
// code (-1: killed, or it didn't start).
func (b Box) Run(ctx context.Context, argv ...string) (string, int) {
	ctx, cancel := context.WithTimeout(ctx, b.Timeout)
	defer cancel()
	cmd := b.command(ctx, argv...)
	var out Capped
	cmd.Stdout, cmd.Stderr = &out, &out
	if start, _ := ctx.Value(liveKey{}).(func() io.WriteCloser); start != nil {
		if w := start(); w != nil {
			defer w.Close()
			both := io.MultiWriter(&out, w) // one writer for both: exec then copies them through one pipe, in order
			cmd.Stdout, cmd.Stderr = both, both
		}
	}
	err := cmd.Run()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) && ctx.Err() == nil {
		return "tool error: " + err.Error(), -1
	}
	code := cmd.ProcessState.ExitCode()
	if b.Whole != nil {
		b.Whole(strings.TrimSpace(out.String()))
	}
	s := b.Limit(strings.TrimSpace(strings.ToValidUTF8(string(out.b), "\uFFFD")), out.lost)
	if ctx.Err() == context.DeadlineExceeded {
		return strings.TrimSpace(s + fmt.Sprintf("\n(command timed out after %ds and was killed. Many slow requests? Send them side by side with xargs -P 8, and print each answer at once: sed -u, grep --line-buffered)", int(b.Timeout.Seconds()))), code
	}
	if s == "" {
		return fmt.Sprintf("(exit code %d, no output)", code), code
	}
	return s, code
}

//go:embed Decompile.java
var decompile string // a script for Ghidra: the recipe for it names it

//go:embed words.txt
var words string // written for osm: paths apps have and don't link

// systemNmap goes before another nmap on $PATH: a self-built one without OpenSSL names no service with -sV.
const systemNmap = "/usr/bin/nmap"

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

// Place puts a file into dir, the jail's home, from outside. A command may have left a link under that name, to have osm write
// somewhere else: a rename replaces a link and never follows it.
func Place(dir, name, text string) error {
	f, err := os.CreateTemp(dir, ".osm-*")
	if err != nil {
		return err
	}
	_, err = f.WriteString(text)
	if err = errors.Join(err, f.Close()); err == nil {
		err = os.Rename(f.Name(), filepath.Join(dir, name))
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}

// OpenPlain opens a file in a folder the jail can write, for reading. A command may have put a link there, to have osm read
// what the jail hides, or a pipe, to make it wait forever: only a plain file is opened.
func OpenPlain(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		f.Close()
		return nil, errors.New("not a plain file")
	}
	return f, nil
}

var jailPath string // the user's whole $PATH, for the jail, when HostPath took folders out of osm's own

// HostPath takes the folders in dirs, which commands in the jail can write, out of osm's own $PATH: an activated
// .venv/bin in the work folder, say. A "bwrap" or "bash" put there would else be started by osm itself, outside the jail.
// Commands in the jail keep the whole $PATH. Call it before anything is started.
func HostPath(dirs ...string) {
	whole := os.Getenv("PATH")
	keep := slices.DeleteFunc(filepath.SplitList(whole), func(p string) bool {
		if !filepath.IsAbs(p) { // "" and "." are the work folder to the shells osm starts
			return true
		}
		if r, err := filepath.EvalSymlinks(p); err == nil {
			p = r
		}
		return slices.ContainsFunc(dirs, func(d string) bool {
			if r, err := filepath.EvalSymlinks(d); err == nil {
				d = r
			}
			return d != "" && (p == d || strings.HasPrefix(p, d+"/"))
		})
	})
	if s := strings.Join(keep, string(os.PathListSeparator)); s != whole {
		jailPath = cmp.Or(jailPath, whole)
		os.Setenv("PATH", s)
	}
}

// command: argv in the jail, in its own process group, which ctx's end kills whole.
func (b Box) command(ctx context.Context, argv ...string) *exec.Cmd {
	jail := []string{"--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp"}
	for _, p := range b.Hide { // before the binds: Dir may sit inside a hidden folder
		if st, err := os.Stat(p); err == nil && st.IsDir() {
			jail = append(jail, "--tmpfs", p)
		} else if err == nil {
			jail = append(jail, "--ro-bind", "/dev/null", p)
		}
	}
	for _, p := range b.Show {
		jail = append(jail, "--ro-bind-try", p, p)
	}
	for _, p := range b.Scratch {
		jail = append(jail, "--tmpfs", p)
	}
	how := "--bind"
	if b.Fixed {
		how = "--ro-bind"
	}
	// .git whole: a hook, a setting, a commondir or a repository in the index runs code at the user's next git command.
	// shortcut: only the work folder's own .git, if it is there and no link; go through the tree when people work above their repositories
	git := filepath.Join(b.Dir, ".git")
	jail = append(jail, how, b.Dir, b.Dir, "--ro-bind-try", git, git, "--bind", b.Home, b.Home, "--clearenv", "--setenv", "HOME", b.Home)
	jail = append(jail, nucleiBinds(b.Home)...)
	if b.Home != "" { // scans need a word list, and few machines have one
		for name, text := range map[string]string{"words.txt": words, "Decompile.java": decompile} {
			if !exists(filepath.Join(b.Home, name)) {
				Place(b.Home, name, text)
			}
		}
	}
	if p, _ := exec.LookPath("nmap"); p != "" && exists(systemNmap) {
		if p, _ = filepath.EvalSymlinks(p); p != systemNmap { // over the file: "timeout 50 nmap" must get it too
			jail = append(jail, "--ro-bind-try", systemNmap, p, "--setenv", "NMAPDIR", "/usr/share/nmap")
		}
	}
	if b.Net {
		jail = append(jail, "--ro-bind-data", "7", "/etc/hosts") // the scope's names, resolved outside: there is no DNS inside
	}
	for _, k := range []string{"PATH", "LANG", "TERM", "USER", "LOGNAME"} { // no DISPLAY: GUI tools fail fast
		v := os.Getenv(k)
		if k == "PATH" && jailPath != "" {
			v = jailPath
		}
		if v != "" {
			jail = append(jail, "--setenv", k, v)
		}
	}
	// in UTF-8, grep takes 20 s for '.{0,200}word.{0,200}' in a minified script; byte by byte it takes 1
	jail = append(jail, "--setenv", "BASH_FUNC_grep%%", `() { LC_ALL=C command grep "$@"; }`)
	if len(b.Headers) > 0 || b.Trace != "" { // curl in a script sends the program's headers too
		var h strings.Builder
		for _, k := range sortedNames(b.Headers) {
			h.WriteString(" -H '" + strings.ReplaceAll(k+": "+b.Headers[k], "'", `'\''`) + "'")
		}
		jail = append(jail, "--setenv", "BASH_FUNC_curl%%", curlFunc(h.String(), b.Trace != ""))
	}
	if b.Trace != "" {
		jail = append(jail, "--bind", b.Trace, traceDir)
	}
	jail = append(jail, "--setenv", "PYTHONUNBUFFERED", "1") // or a script that runs out of time has printed nothing
	for _, kv := range b.Env {
		k, v, _ := strings.Cut(kv, "=")
		jail = append(jail, "--setenv", k, v)
	}
	// --new-session: no controlling terminal, so a command can't open /dev/tty to read your keys or write escapes
	jail = append(jail, "--chdir", b.Dir, "--unshare-pid", "--die-with-parent", "--new-session")
	if !b.Net {
		jail = append(jail, "--unshare-net")
	}
	// a model command must not take the machine down (sft12 grew one past 16 GB): 4 GB heap, 2 GB files
	jail = append(jail, "prlimit", "--data=4294967296", "--fsize=2147483648", "--")
	prog, args := "bwrap", append(jail, argv...)
	if b.Net {
		var err error
		if prog, args, err = b.netCommand(ctx, args); err != nil { // never fall back to the host's network
			prog, args = "sh", []string{"-c", `echo "(network sandbox: $1)"; exit 125`, "sh", err.Error()}
		}
	}
	cmd := exec.CommandContext(ctx, prog, args...)
	// own process group: on timeout kill the whole pipeline, not just the shell (rev on binary input loops forever)
	// and it ends with osm, also when osm is killed: a scan must not go on that nobody watches
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 2 * time.Second
	return cmd
}

func (b Box) max() int { return cmp.Or(b.Max, MaxOut) }

// Limit cuts s to max chars for the model, saving all of it to a spill file the note names. lost: bytes
// already dropped before s (Capped's overflow).
func (b Box) Limit(s string, lost int) string {
	n := utf8.RuneCountInString(s)
	if n <= b.max() {
		return s
	}
	note := fmt.Sprintf("%d more chars truncated", n-b.max()+lost) // ctf/env.py's wording, which the model knows
	if f, err := spillFile(b.Spill); err == nil {
		_, err = f.WriteString(s)
		if f.Close() == nil && err == nil {
			note += "; all of it: " + f.Name()
		}
	}
	return string([]rune(s)[:b.max()]) + "\n... [" + note + "]"
}

func spillFile(dir string) (*os.File, error) {
	if dir == "" {
		return nil, errors.New("no spill folder")
	}
	return os.CreateTemp(dir, "out-*.txt")
}

type Tools struct {
	Box   Box
	Scope scope.Scope
	HTTP  *http.Client
	Ask   func(ctx context.Context, tool, input string) bool          // before an in-scope call runs: false = don't (nil runs all)
	Extra *Extra                                                      // the chat's loadable tools; nil = only the trained two
	Watch func(context.Context) (context.Context, context.CancelFunc) // ends background jobs on the kill switch (audit.Log.Watch); nil = none
	Plan  bool                                                        // plan mode: only read-only calls run

	AllowChanges bool // prove_change may run with nobody to ask (one-shot -allow-changes)

	loaded  []string        // loaded tools, in load order
	guided  bool            // the model has the Caido guide
	h1Told  bool            // and the one for HackerOne
	had     map[string]bool // playbooks it has, or was told of
	servers bool            // it was told of the MCP servers
	hints   int             // how often Sign spoke
	// the model has the recon method, of the investigation that is open
	reconTold   bool
	recalled    map[string]bool     // assets whose memory this conversation has
	Recalled    string              // those that the latest Offer told of
	stepsBefore int                 // of the map, when the job began
	wrote       string              // file name of recon's last report
	doubts      string              // what in it nobody has seen
	look        func(string) string // stands in for lookAt in tests
	root        *Tools              // a helper's: the main agent's tools, which hold what they share (nil = this is it)
	jobMu       sync.Mutex
	jobs        []*job // background jobs, id = index+1

	sentMu     sync.Mutex                  // request_as GETs run in parallel
	sent       []string                    // requests that may have changed something: what the model posted itself proves nothing
	read       map[string]string           // script URL -> the addresses found in it
	asked      map[string]bool             // "account URL" of every range this agent asked for since it last changed something
	walk       map[string][2]int           // address with a range -> where its last empty range ended, and how many were empty in a row
	shown      map[string]bool             // addresses and hidden fields it has seen on pages, or was told of (its own)
	told       map[string]bool             // scripts whose addresses this agent has seen (its own, not shared)
	gates      []gate                      // addresses that the app's code offers only to a role
	menus      map[string]map[string]*menu // page, account: what it got there
	startAsked map[string]bool             // "account URL" of the start pages that startMenus asked for
	proved     map[string]bool             // owner and URL already proven: not replayed again
	lists      map[string]string           // recon's lists as last written for the commands
	hosts      []string                    // names under the scope's *.domains seen in answers, newest last
	acts       *regexp.Regexp              // addresses that change something, by their API description
	next       time.Time                   // when the next request may go: Extra.Rate, or a 429
	slow       time.Duration               // least time between requests, once a target said 429
	loginMu    sync.Mutex
	fresh      map[string]relogin // account -> its renewed login
	inCaido    map[string]string  // requestKey -> its id in Caido's history

	bugs     map[recon.Program]string // what is known of a version (sentMu)
	bugsTold map[recon.Program]bool   // the versions this agent heard about (its own)

	guardMu   sync.Mutex
	hostsSeen map[string]*hostState // what the guard knows of each host, by hostKey
}

// Helper: the same tools for a helper: what it loads is its own; the background jobs and the record of what was
// sent (one agent's planted value must not prove another's finding) stay shared.
func (t *Tools) Helper() *Tools {
	return &Tools{Box: t.Box, Scope: t.Scope, HTTP: t.HTTP, Ask: t.Ask, Extra: t.Extra, Watch: t.Watch, Plan: t.Plan, AllowChanges: t.AllowChanges,
		loaded: slices.Clone(t.loaded), root: t.shared()}
}

func (t *Tools) shared() *Tools {
	if t.root != nil {
		return t.root
	}
	return t
}

// Result of one call. Ran: it executed against the target, so its output is evidence. Input: what the model sent.
// Exit and Took: a jailed command's exit code and run time (after any approval), for the screen.
type Result struct {
	Out, Input, Blocked string
	Ran                 bool
	Exit                int
	Took                time.Duration
	Verdict             *evidence.Verdict   // a proof tool's: what it proved, or why not
	Also                []*evidence.Verdict // more proofs of the same call
}

// call runs one tool call. Failures are output, not errors.
func (t *Tools) call(ctx context.Context, name, args string) Result {
	var a map[string]any
	if err := json.Unmarshal([]byte(args), &a); err != nil || a == nil {
		return Result{Out: "arguments must be a JSON object", Input: args}
	}
	str := func(k string) string {
		if v, ok := a[k]; ok && v != nil {
			if s, ok := v.(string); ok {
				return s
			}
			return fmt.Sprint(v)
		}
		return ""
	}
	num := func(k string) int { f, _ := a[k].(float64); return int(f) }
	if t.Extra != nil && strings.HasPrefix(name, "mcp__") {
		return t.callMCP(ctx, name, a, args)
	}
	if t.Extra != nil && groupOf(name) != "" {
		if msg := t.NotLoaded(name); msg != "" {
			return Result{Out: msg, Input: args}
		}
		switch name {
		case "read":
			return t.readFile(str("path"), num("offset"), num("limit"))
		case "edit":
			return t.editFile(ctx, str("path"), str("old"), str("new"))
		case "write":
			return t.writeFile(ctx, str("path"), str("content"))
		case "grep":
			return t.grepFiles(str("pattern"), str("path"))
		case "glob":
			return t.globFiles(str("pattern"))
		case "prove_xss":
			return t.proveXSS(ctx, str("victim"), str("url"), str("attacker"), str("method"), str("inject_url"), str("body"), str("again") == "true")
		case "guess_xss_params":
			return t.guessXSSParams(ctx, str("account"), str("url"))
		case "xss_spots":
			return t.xssSpots(ctx, str("account"), str("url"))
		case "prove_callback":
			return t.proveCallback(ctx, str("account"), str("method"), str("url"), str("body"))
		case "prove_injection":
			return t.proveInjection(ctx, str("kind"), str("account"), str("method"), str("url"), str("body"))
		case "nuclei":
			return t.nuclei(ctx, str("url"), str("check"), str("account"))
		case "remember":
			if err := Remember(t.Extra.Memory, str("note")); err != nil {
				return Result{Out: "(not saved: " + err.Error() + ")", Input: str("note")}
			}
			return Result{Out: "noted", Input: str("note")}
		case "recon_lookup", "recon_probe", "recon_ports", "recon_map", "recon_note":
			return t.recon(ctx, name, str, num("id"))
		case "job_start":
			return t.jobStart(ctx, str("command"), str("talk") == "true")
		case "job_send":
			return t.jobSend(ctx, num("id"), str("text"), num("wait"))
		case "job_check":
			return t.jobCheck(ctx, num("id"), num("wait"))
		case "job_stop":
			return t.jobStop(num("id"))
		}
	}
	if len(t.accountNames()) > 0 || t.Extra != nil && t.Extra.Look && (name == "request_as" || name == "crawl") {
		switch name {
		case "crawl":
			return t.crawl(ctx, str("account"), str("url"))
		case "request_as":
			return t.requestAs(ctx, str("account"), str("method"), str("url"), str("body"))
		case "prove_access":
			return t.proveAccess(ctx, str("owner"), str("attacker"), str("url"))
		case "prove_change":
			return t.proveChange(ctx, str("owner"), str("attacker"), str("read_url"), str("field"), str("method"), str("url"), str("body"))
		}
	}
	if t.Extra != nil && t.Extra.Caido != nil {
		switch name {
		case "caido_search":
			return t.caidoSearch(ctx, str("filter"))
		case "caido_read":
			return t.caidoRead(ctx, str("id"))
		case "caido_show":
			return t.caidoShow(ctx, str("what"))
		case "caido_docs":
			return t.caidoDocs(ctx, str("query"))
		case "caido_do":
			return t.caidoDo(ctx, str("action"), str("name"), str("id"), str("in"), str("out"))
		}
	}
	switch name {
	case "load":
		if t.Extra != nil {
			return t.load(ctx, str("name"))
		}
	case "knowledge":
		if t.Extra != nil {
			return t.knowledge(ctx, str("query"))
		}
	case "run_shell":
		c := str("command")
		if err := t.checkCommand(c); err != nil {
			r := t.scopeBlocked(c, err)
			if t.Box.Net && t.Scope.Mentions(c) { // often a test for SSRF: the shell can't tell a value from a target
				r.Out += "\n(if that address is only a value you give an allowed target, write it inside that target's own URL, or send it with http_request: there only the address the request goes to is checked)"
			}
			return r
		}
		b := t.box()
		b.Net = b.Net && len(t.Stopped()) == 0 // a script can reach a stopped host without naming it
		return t.runIn(ctx, b, name, c, "bash", "-c", c)
	case "http_request":
		m := strings.ToUpper(str("method"))
		if m == "" {
			m = "GET"
		}
		u := strings.TrimSpace(str("url"))
		if u != "" && !schemeRE.MatchString(u) {
			u = "http://" + u // what curl makes of it; said here, so that every check below reads the address that is asked for
		}
		// -q: no .curlrc, which the model's commands could plant. --url: never a flag. --proto: gopher:// and its like
		// send any bytes, so a "GET" there could be a POST
		argv := []string{"curl", "-q", "-s", "-i", "-m", "20", "-X", m, "--proto", "=http,https", "--url", u}
		in := "curl -s -i -m 20 -X " + m + " " + u // ctf/env.py's curl_cmd
		if body := str("body"); body != "" {
			argv, in = append(argv, "--data-raw", body), in+" --data-raw "+body
		}
		if err := t.Scope.CheckURL(u); err != nil {
			return t.scopeBlocked(in, err)
		}
		if l := strings.ToLower(u); !strings.HasPrefix(l, "http://") && !strings.HasPrefix(l, "https://") {
			return Result{Out: "(not run: http_request sends http and https only)", Input: in}
		}
		if t.Extra != nil && t.Extra.NoWrites && writes(strings.ToUpper(m), u, str("body")) {
			return noWrite(in)
		}
		b, start, whole := t.box(), time.Now(), ""
		b.Whole = func(out string) {
			whole = out
			t.record(ctx, Account{}, m, u, str("body"), out, time.Since(start))
			t.observe(ctx, Account{}, m, u, str("body"), out)
		}
		if ct := bodyType(str("body")); ct != formType { // curl's own
			argv = append(argv, "-H", "Content-Type: "+ct)
		}
		argv = append(argv, "-g") // one approved address is one request: no [1-20] or {a,b} ranges of curl's own
		r := t.runIn(ctx, b, name, in, append(argv, t.programHeaders()...)...)
		if m == "GET" && r.Exit == 0 && t.Extra != nil {
			r.Out += t.scripts(ctx, u, whole)
		}
		return r
	}
	avail := "run_shell, http_request"
	if t.Extra != nil {
		avail = strings.Join(append([]string{avail, "knowledge", "load"}, t.loaded...), ", ")
	}
	return Result{Out: fmt.Sprintf("unknown tool '%s'; available: %s", name, avail), Input: args}
}

// scopeBlocked: what the model sees when a call names a target outside the scope.
func (t *Tools) scopeBlocked(in string, err error) Result {
	return Result{Input: in, Blocked: err.Error(),
		Out: fmt.Sprintf("(not run: blocked by scope: %v. Allowed targets: %s)", err, t.Scope)}
}

// allowed asks the user (t.Ask) about a call that passed its checks; false comes with the result the model sees.
func (t *Tools) allowed(ctx context.Context, name, in string) (Result, bool) {
	// a review may run anything: its jail has no network and can't write to the folder
	if t.Plan && !t.ReadOnly(name, in) && !(t.Box.Fixed && !t.Box.Net && name == "run_shell") {
		return Result{Input: in, Blocked: "plan mode", Out: "(not run: plan mode: only looking. Put this step in the plan or report. What works: read, grep, glob, GET requests, and shell commands made of ls, cat, head, tail, grep, find, sed -n 10,20p, file, stat, strings, jq and the like, without > or $().)"}, false
	}
	if t.Ask != nil && !t.Ask(ctx, name, in) {
		return Result{Input: in, Blocked: "the user declined", Out: "(not run: the user declined)"}, false
	}
	return Result{}, true
}

// box is the jail with the scope as it is now (/scope can change it between calls).
func (t *Tools) box() Box {
	b := t.Box
	b.Scope = t.Scope
	t.shared().sentMu.Lock()
	b.Names = slices.Clone(t.shared().hosts)
	slow := t.shared().slow
	t.shared().sentMu.Unlock()
	if t.Extra != nil {
		b.Headers, b.Rate = t.Extra.Headers, t.Extra.Rate
		if t.Extra.Lab {
			b.Back = LabNets()
		}
	}
	if n := int(time.Second / max(slow, 1)); slow > 0 && (b.Rate == 0 || n < b.Rate) {
		b.Rate = max(n, 1)
	}
	if t.Extra != nil && t.Extra.Caido != nil {
		b.Deny = t.Extra.Caido.LocalPort()
	}
	return b
}

const maxHosts = 300 // names the jail is told about

// see remembers names under the scope's *.domains, so that later commands can reach them.
func (t *Tools) see(out string) {
	names := t.Scope.NamesIn(out)
	if len(names) == 0 {
		return
	}
	s := t.shared()
	s.sentMu.Lock()
	defer s.sentMu.Unlock()
	for _, n := range names {
		if !slices.Contains(s.hosts, n) {
			s.hosts = append(s.hosts, n)
		}
	}
	s.hosts = s.hosts[max(0, len(s.hosts)-maxHosts):]
}

var retryRE = regexp.MustCompile(`(?im)^retry-after:[ \t]*(\d{1,6})[ \t]*\r?$`)

// tooFast: the target answered 429, so nothing goes out until the time it names, or 5 s. Half a minute at most: a hunt
// shouldn't stand still for an hour, and the answer tells the model.
func (t *Tools) tooFast(out string) bool {
	if status(out) != "429" {
		return false
	}
	wait := 5 * time.Second
	head, _, _ := strings.Cut(strings.ReplaceAll(out, "\r\n", "\n"), "\n\n")
	if m := retryRE.FindStringSubmatch(head); m != nil {
		n, _ := strconv.Atoi(m[1])
		wait = min(time.Duration(n)*time.Second, 30*time.Second)
	}
	s := t.shared()
	s.sentMu.Lock()
	defer s.sentMu.Unlock()
	if until := time.Now().Add(wait); s.next.Before(until) {
		s.next = until
		s.slow = min(max(2*s.slow, 250*time.Millisecond), slowest) // and slower from here on
	}
	return true
}

// pace waits until the next request may go: at the program's rate, and not before a target that said 429 allows it.
func (t *Tools) pace(ctx context.Context) {
	step := time.Duration(0)
	if t.Extra != nil && t.Extra.Rate > 0 {
		step = time.Second / time.Duration(t.Extra.Rate)
	}
	s := t.shared()
	s.sentMu.Lock()
	step = max(step, s.slow)
	at := s.next
	if now := time.Now(); at.Before(now) {
		at = now
	}
	s.next = at.Add(step)
	s.sentMu.Unlock()
	select {
	case <-time.After(time.Until(at)):
	case <-ctx.Done():
	}
}

// run asks first (after the scope check passed), then runs argv in the jail.
func (t *Tools) run(ctx context.Context, name, in string, argv ...string) Result {
	return t.runIn(ctx, t.box(), name, in, argv...)
}

func (t *Tools) runIn(ctx context.Context, b Box, name, in string, argv ...string) Result {
	if r, ok := t.allowed(ctx, name, in); !ok {
		return r
	}
	if name == "http_request" {
		t.pace(ctx)
	}
	start := time.Now()
	whole := b.Whole
	b.Whole = func(out string) {
		t.see(out)
		if name == "http_request" {
			t.tooFast(out)
		}
		if whole != nil {
			whole(out)
		}
	}
	end, all := func() string { return "" }, ""
	if name == "run_shell" && b.Net {
		ctx, end = t.watch(ctx, in)
		if t.Extra != nil {
			b.Trace, _ = os.MkdirTemp("", "osm-net-") // not in the jail's home: a command could put a link in its place
			see := b.Whole
			b.Whole = func(out string) { all = out; see(out) }
		}
	}
	out, code := b.Run(ctx, argv...)
	if b.Trace != "" {
		out += t.filtered(b.Trace, in, all)
		os.RemoveAll(b.Trace)
	}
	if why := end(); why != "" {
		out += "\n\n[osm] Ended early: " + why
	}
	return Result{Out: out, Input: in, Ran: true, Exit: code, Took: time.Since(start)}
}

// readOnlyCmds: commands that only read, each with the flags that would make it write or run something else.
var readOnlyCmds = map[string][]string{
	"ls": nil, "cat": nil, "head": nil, "tail": nil, "strings": nil, "grep": nil, "wc": nil, "stat": nil, "pwd": nil,
	"echo": nil, "cd": nil, "base64": nil, "base32": nil, "sha256sum": nil, "sha1sum": nil, "md5sum": nil, "od": nil,
	"hexdump": nil, "tr": nil, "cut": nil, "rev": nil, "readelf": nil, "objdump": nil, "diff": nil, "cmp": nil,
	"id": nil, "uname": nil, "true": nil, "which": nil, "du": nil, "jq": nil, "sort": nil, "uniq": nil,
	"file": nil,
	"nm":   {"--plugin"}, // it loads a library, and so runs code
	"find": {"-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf", "-fls"},
}

const (
	drasticWord = `(?:cancel|clear|create|deactivate|delete|destroy|disable|drop|flush|populate|purge|re-?init|reboot|remove|reset|restart|revoke|seed|shutdown|truncate|unsubscribe|wipe|log-?_?out|sign-?_?out)`
	drasticEnd  = `(?:[/?#&\s"']|$)`
	// a part of the path that starts with such a word, or ends with one: /createdb, /users/delete_all, /db-reset
	drasticPath = `/(?:[^\s?#"']*/)?(?:` + drasticWord + `[^\s/]*|[^\s/?#"']*[-_]` + drasticWord + drasticEnd + `)`
)

var schemeRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://`)

var (
	// and in the query: ?action=delete, ?delete=7
	drasticRE = regexp.MustCompile(`(?i)https?://[^\s/?#]+(?:` + drasticPath + `|[^\s#]*[?&](?:(?:_?method|act|action|cmd|command|do|op|operation|task)=)?` + drasticWord + `(?:[-_]?(?:all|id|user))?(?:=|` + drasticEnd + `))`)
	// in a script the host is often a variable: "$B/createdb", B + "/createdb"
	varPathRE = regexp.MustCompile(`(?i)(?:^|[\s"'}]|\$\w+)` + drasticPath)
	createRE  = regexp.MustCompile(`(?i)/create[\w-]*`)
	anewRE    = regexp.MustCompile(`(?i)db|database|table|schema`)
	clientRE  = regexp.MustCompile(`(?i)\b(curl|wget|httpx?|requests|urllib|http\.client|aiohttp|fetch|ffuf|wfuzz)\b`)
)

// Drastic: a request for an address that by its name changes something, whatever the method: GET /createdb empties a
// database. input is what Ask gets.
func Drastic(tool, input string) bool {
	switch tool {
	case "http_request", "request_as", "prove_access", "crawl":
		return drasticRE.MatchString(input)
	case "run_shell", "job_start":
		return clientRE.MatchString(input) && (drasticRE.MatchString(input) || varPathRE.MatchString(input))
	}
	return false
}

// Acts: Drastic, or an address whose API description says that a GET there changes something.
func (t *Tools) Acts(tool, input string) bool {
	if t.Extra != nil && t.Extra.Lab { // what is new in a lab hurts nobody, but /createdb empties it
		input = createRE.ReplaceAllStringFunc(input, func(p string) string {
			if anewRE.MatchString(p) {
				return p
			}
			return "/"
		})
	}
	if Drastic(tool, input) {
		return true
	}
	if shell := tool == "run_shell" || tool == "job_start"; shell && !clientRE.MatchString(input) ||
		!shell && !slices.Contains([]string{"http_request", "request_as", "prove_access", "crawl"}, tool) {
		return false
	}
	re := t.described()
	return re != nil && re.MatchString(input)
}

// described: the addresses learnAct was told of, nil for none.
func (t *Tools) described() *regexp.Regexp {
	s := t.shared()
	s.sentMu.Lock()
	defer s.sentMu.Unlock()
	return s.acts
}

var paramPart = regexp.MustCompile(`\\\{[^/]*?\\\}`) // {id}, after QuoteMeta

// learnActs notes the paths of an API description whose GET changes something, such as /setup: "Creates the database".
func (t *Tools) learnActs(paths []string) {
	s := t.shared()
	s.sentMu.Lock()
	defer s.sentMu.Unlock()
	for _, p := range paths {
		one := paramPart.ReplaceAllString(regexp.QuoteMeta(p), `[^/?#\s"']+`) + `/?(?:[?#&\s"']|$)`
		if s.acts != nil {
			if strings.Contains(s.acts.String(), one) {
				continue
			}
			one = s.acts.String() + "|" + one
		}
		s.acts = regexp.MustCompile(one)
	}
}

var (
	guesserRE = regexp.MustCompile(`(?i)(?:^|[\s;|&(])(?:hydra|medusa|ncrack|patator)\s[^\n;|]*-[a-zA-Z]`)
	loopRE    = regexp.MustCompile(`(?i)\bfor\s+\(?\w+(?:\s*,\s*\w+)*\)?\s+in\b|\b(?:while|until|xargs|parallel|ffuf|wfuzz)\b`)
	signinRE  = regexp.MustCompile(`(?i)log-?_?in\b|sign-?_?in\b|/(?:token|sessions?|auth(?:enticate)?)\b`)
	passRE    = regexp.MustCompile(`(?i)pass(?:word|wd)?|pwd|\bpin\b|\botp\b`)
)

// Guesses: a command that by its text tries logins in a row. osm can't count the failed ones there, and a handful locks
// an account.
func Guesses(tool, input string) bool {
	return (tool == "run_shell" || tool == "job_start") && (guesserRE.MatchString(input) ||
		clientRE.MatchString(input) && loopRE.MatchString(input) && signinRE.MatchString(input) && passRE.MatchString(input))
}

// ReadOnly: the call only reads, so /mode auto runs it without asking. input is what Ask gets. Fails closed:
// whatever these rules can't read asks.
// shortcut: no shell parser, only quotes (plainShell); variables and $(…) ask.
func (t *Tools) ReadOnly(tool, input string) bool {
	if t.Extra != nil && strings.HasPrefix(tool, "mcp__") {
		t.Extra.mu.Lock() // a helper may be loading some
		defer t.Extra.mu.Unlock()
		m, ok := t.Extra.mcpTools[tool]
		return ok && m.tool.Annotations.ReadOnlyHint
	}
	switch tool {
	case "read", "grep", "glob", "caido_search", "caido_read", "caido_show", "caido_docs", "knowledge",
		"recon_lookup", "recon_probe", "recon_map", "recon_note":
		return true
	case "http_request": // "curl -s -i -m 20 -X METHOD URL", with no body
		f := strings.Fields(input)
		return len(f) == 8 && (f[6] == "GET" || f[6] == "HEAD") && !t.Acts(tool, input)
	case "request_as":
		return !strings.Contains(input, "\n") && (strings.HasPrefix(input, "GET ") || strings.HasPrefix(input, "HEAD ")) && !t.Acts(tool, input)
	case "prove_access", "crawl":
		return !t.Acts(tool, input)
	case "run_shell", "job_start":
		return readOnlyShell(input)
	}
	return false
}

// Independent: the call only reads, so it can run at the same time as others like it.
func (t *Tools) Independent(c Call) bool {
	var a struct{ Command, Method, URL string }
	json.Unmarshal([]byte(c.Args), &a)
	switch c.Name {
	case "read", "grep", "glob", "caido_search", "caido_read", "caido_show", "caido_docs", "knowledge", "recon_lookup":
		return true
	case "http_request":
		m := strings.ToUpper(a.Method)
		return (m == "" || m == "GET" || m == "HEAD") && !t.Acts(c.Name, a.URL)
	case "run_shell":
		return readOnlyShell(a.Command)
	}
	return false
}

// noErrors: "2>/dev/null" and "2>&1" as whole words, which write nothing.
var noErrors = regexp.MustCompile(`\s2>(/dev/null|&1)(\s|[;|]|$)`)

// plainShell takes the quotes away: what stood inside them stays part of its word, with the characters that mean something
// to a shell as "_", so a * that is left is one the shell expands. ok is false for what it doesn't follow: $, backquotes, comments, more lines, an open quote.
func plainShell(in string) (out string, ok bool) {
	var b strings.Builder
	quote := rune(0)
	rs := []rune(in)
	for i := 0; i < len(rs); i++ {
		r := rs[i]
		text := quote != 0
		switch {
		case r == '\n' || r == '\r':
			return "", false
		case quote == '\'' && r != '\'': // everything is text
		case r == quote && text:
			quote = 0
			continue
		case !text && (r == '\'' || r == '"'):
			quote = r
			continue
		case r == '`' || r == '$' && !(text && i+1 < len(rs) && rs[i+1] == '"'): // "x$" ends a pattern
			return "", false
		case r == '\\':
			if i++; i == len(rs) || rs[i] == '\n' || rs[i] == '\r' {
				return "", false
			}
			r, text = rs[i], true
		case r == '#' && !text:
			return "", false
		}
		if text && (unicode.IsSpace(r) || strings.ContainsRune("<>|;&(){}*?[", r)) {
			r = '_'
		}
		b.WriteRune(r)
	}
	return b.String(), quote == 0
}

// readArgs: what these may get, as each has a way to write a file: sort -o (and --compress-program runs one), uniq IN OUT, file -C.
var readArgs = map[string]*regexp.Regexp{
	"sort": regexp.MustCompile(`^(-[bcdfghimnrsuzCMRV]+|-k[\d,.]*[bdfgiMhnrRV]*|-t.?|[^-].*)$`),
	"uniq": regexp.MustCompile(`^-[cdiuz]+$`),
	"file": regexp.MustCompile(`^(-[bhikLNnprsvzZ0]+|--(brief|mime|mime-type|mime-encoding|extension|keep-going|dereference|uncompress)|[^-].*)$`),
}

var linesRE = regexp.MustCompile(`^\d+(,\d+)?p$`)

func readOnlyShell(input string) bool {
	input, ok := plainShell(input)
	if !ok {
		return false
	}
	input = noErrors.ReplaceAllString(input, " $2")
	if strings.ContainsAny(input, "<>(){}") { // {-delete,-print} is a flag too
		return false
	}
	input = strings.NewReplacer("&&", ";", "||", ";", "|", ";").Replace(input)
	if strings.Contains(input, "&") { // a background job
		return false
	}
	ran := false
	for _, seg := range strings.Split(input, ";") {
		f := strings.Fields(seg)
		if len(f) == 0 {
			continue
		}
		if banned := readOnlyCmds[f[0]]; (banned != nil || readArgs[f[0]] != nil || f[0] == "sed") && slices.ContainsFunc(f[1:], func(a string) bool {
			return strings.ContainsAny(a[:1], "*?[") || a[0] == '-' && strings.ContainsAny(a, "*?[") || f[0] == "nm" && a[0] == '@'
		}) { // a file may be named "-oX", and then it is a flag; nm reads more flags from @FILE
			return false
		}
		if f[0] == "sed" { // only sed -n 10,20p FILE: its other commands can write files and run programs
			if len(f) < 3 || f[1] != "-n" || !linesRE.MatchString(f[2]) || slices.ContainsFunc(f[3:], func(a string) bool { return a[0] == '-' }) {
				return false
			}
			ran = true
			continue
		}
		banned, ok := readOnlyCmds[f[0]]
		if !ok {
			return false
		}
		for _, a := range f[1:] {
			if re := readArgs[f[0]]; re != nil && !re.MatchString(a) {
				return false
			}
			for _, b := range banned {
				if a == b || strings.HasPrefix(a, b+"=") || len(a) > 2 && strings.HasPrefix(a, "--") && strings.HasPrefix(b, a) { // --comp is --compile
					return false
				}
			}
		}
		ran = true
	}
	return ran
}

// Call parsed from reply text, for when the server left a <tool_call> unparsed. Args is a JSON object string.
type Call struct{ Name, Args, Err string }

var (
	callRE  = regexp.MustCompile(`(?s)<tool_call>\s*(.*?)\s*</tool_call>`)
	xmlCall = regexp.MustCompile(`(?s)^<function=([^>\n]+)>(.*?)</function>$`)
	xmlArg  = regexp.MustCompile(`(?s)<parameter=([^>\n]+)>\n?(.*?)\n?</parameter>`)
)

// StripCalls removes the <tool_call> blocks TextCalls parses.
func StripCalls(text string) string { return strings.TrimSpace(callRE.ReplaceAllString(text, "")) }

// TextCalls parses Qwen3 '<tool_call>{json}</tool_call>' and Qwen4 '<tool_call><function=N><parameter=K>V
// </parameter></function></tool_call>' blocks (port of qwen_agent.py calls()).
func TextCalls(text string) []Call {
	var out []Call
	for _, m := range callRE.FindAllStringSubmatch(text, -1) {
		if x := xmlCall.FindStringSubmatch(strings.TrimSpace(m[1])); x != nil {
			args := map[string]string{}
			for _, p := range xmlArg.FindAllStringSubmatch(x[2], -1) {
				args[strings.TrimSpace(p[1])] = p[2]
			}
			b, _ := json.Marshal(args)
			out = append(out, Call{Name: strings.TrimSpace(x[1]), Args: string(b)})
			continue
		}
		var c struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal([]byte(m[1]), &c); err != nil {
			out = append(out, Call{Name: "?", Args: "{}", Err: "invalid tool call (neither JSON nor <function=...>)"})
			continue
		}
		var buf bytes.Buffer
		if json.Compact(&buf, c.Arguments) != nil {
			buf.Reset()
			buf.WriteString("{}")
		}
		out = append(out, Call{Name: c.Name, Args: buf.String()})
	}
	return out
}
