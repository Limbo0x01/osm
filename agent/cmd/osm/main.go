// osm is the OSM agent. With no task it opens the interactive chat (models and providers in ~/.osm/config.json,
// /help for commands). With -dir or -url it runs one CTF challenge, a folder or a web app, against any
// OpenAI-compatible model endpoint: a local llama-server (--jinja), or a hosted API with its key in $OSM_API_KEY.
//
//	osm
//	osm -dir ~/chal/babyp -desc "Decode the note" -cat crypto -fmt 'EGCTF{...}'
//	OSM_API_KEY=... osm -endpoint https://api.openai.com/v1 -model gpt-5 -dir ~/chal/babyp -desc "Decode the note"
//	osm -url http://127.0.0.1:8000 -desc "login bypass"
//	osm -resume ~/.osm/runs/20261219-150000/state.json
//
// Prints a JSON result line on stdout, progress on stderr. Exit 0 = a flag passed the evidence gate,
// 1 = no flag, 2 = error / killed / refused to start.
package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"osm/internal/audit"
	"osm/internal/blackboard"
	"osm/internal/config"
	"osm/internal/evidence"
	"osm/internal/graph"
	"osm/internal/lessons"
	"osm/internal/loop"
	"osm/internal/mcp"
	"osm/internal/model"
	"osm/internal/scope"
	"osm/internal/supervisor"
	"osm/internal/term"
	"osm/internal/tools"
)

// defaultFmt: no format named, so don't guess a prefix (qwen_agent.py DEFAULT_FMT).
const defaultFmt = "the usual CTF format PREFIX{...}, e.g. flag{...} or EGCTF{...}"

const tail = "Use the tools to solve it, then reply with the flag."

// folderTask: the wording the model was trained on (qwen_agent.py ctf_prompt, folder form).
func folderTask(dir, desc, cat, flagFmt string) string {
	var names []string
	es, _ := os.ReadDir(dir)
	for _, e := range es {
		if e.Name() != "challenge.txt" && len(names) < 20 {
			names = append(names, e.Name())
		}
	}
	files := strings.Join(names, ", ")
	if files == "" {
		files = "no files"
	}
	if desc == "" {
		desc = "Find the flag."
	}
	if flagFmt == "" {
		flagFmt = defaultFmt
	}
	return fmt.Sprintf("CTF challenge (%s): %s Challenge files are in %s, your shell's working directory (%s). "+
		"The flag looks like %s. %s", cat, desc, dir, files, flagFmt, tail)
}

// webTask: qwen_agent.py ctf_prompt, URL form.
func webTask(url, desc, flagFmt string) string {
	desc = strings.Trim(desc, " .,:-")
	if len(desc) > 8 {
		desc = strings.ToUpper(desc[:1]) + desc[1:] + ". "
	} else {
		desc = ""
	}
	if flagFmt == "" {
		flagFmt = defaultFmt
	}
	return fmt.Sprintf("CTF challenge (web): A web app is running at %s (reachable from your shell). %sFind the flag. "+
		"The flag looks like %s. %s", url, desc, flagFmt, tail)
}

// backTask tells how a target in a container on this machine reaches a server that a command starts: for SSRF, XXE and scripts in a bot's page.
func backTask(sc scope.Scope) string {
	var at []string
	for _, p := range tools.LabNets() {
		at = append(at, p.Addr().String())
	}
	if len(at) == 0 || !tools.Here(sc) {
		return ""
	}
	how := ""
	if !sc.Loopback() {
		how = " You may also reach the servers behind it: allowed are " + sc.String() + "."
	}
	return how + " If the app should call you: a server that your command starts on 0.0.0.0, on any port, is open to it at " + strings.Join(at, " or ") + "."
}

// gate is the terminal's output, shut while the user's editor has the terminal: what osm draws meanwhile is dropped,
// and the chat draws the whole screen again afterwards.
type gate struct {
	mu   sync.Mutex
	shut bool
}

func (g *gate) Write(p []byte) (int, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.shut {
		return len(p), nil
	}
	return os.Stdout.Write(p)
}

func (g *gate) set(shut bool) {
	g.mu.Lock()
	g.shut = shut
	g.mu.Unlock()
}

// chatMain opens the chat on the terminal: raw keys, bracketed paste, and the terminal mode restored on every way
// out (return, panic, SIGTERM/SIGHUP/SIGINT).
func chatMain(home, kill, jailHome string, timeout time.Duration) int {
	if !term.IsTerminal(0) || !term.IsTerminal(1) {
		fmt.Fprintln(os.Stderr, "osm: the chat needs a terminal; give -dir or -url to run one challenge")
		return 2
	}
	restore, err := term.MakeRaw(0)
	if err != nil {
		fmt.Fprintf(os.Stderr, "osm: %v\n", err)
		return 2
	}
	var once sync.Once
	cleanup := func() {
		once.Do(func() {
			os.Stdout.WriteString("\x1b[?1006l\x1b[?1003l\x1b[?1002l\x1b[?1000l\x1b[?2004l\x1b[?1004l\x1b[23;0t\x1b[?25h")
			restore()
		})
	}
	defer cleanup()
	defer func() {
		if r := recover(); r != nil {
			cleanup()
			panic(r)
		}
	}()
	keys, err := term.NewKeyboard(0)
	if err != nil {
		fmt.Fprintf(os.Stderr, "osm: %v\n", err)
		return 2
	}
	out, lent := &gate{}, atomic.Int32{} // lent: the editor has the terminal, or had it a moment ago
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGINT)
	// a signal skips the chat's own exit, which leaves the full screen and prints the conversation: leave it here
	go func() {
		for s := range sig {
			if s != syscall.SIGINT || lent.Load() == 0 { // Ctrl+C in the editor is the editor's
				os.Stdout.WriteString("\x1b[?1049l")
				cleanup()
				os.Exit(2)
			}
		}
	}()
	// edit hands the terminal to the user's editor on one file: the normal screen, the usual input mode, and osm
	// neither reads a key nor draws until the editor ends.
	edit := func(path string) error {
		args := strings.Fields(cmp.Or(strings.TrimSpace(os.Getenv("VISUAL")), strings.TrimSpace(os.Getenv("EDITOR")), "vi"))
		back := keys.Lend()
		out.set(true)
		lent.Add(1)
		os.Stdout.WriteString("\x1b[?1006l\x1b[?1003l\x1b[?1002l\x1b[?1000l\x1b[?2004l\x1b[?1004l\x1b[?25h\x1b[?1049l")
		restore()
		ed := exec.Command(args[0], append(args[1:], path)...)
		ed.Stdin, ed.Stdout, ed.Stderr = os.Stdin, os.Stdout, os.Stderr
		err := ed.Run()
		term.MakeRaw(0) // restore still brings back the mode osm started in
		os.Stdout.WriteString("\x1b[?1049h\x1b[H\x1b[2J\x1b[?2004h\x1b[?1004h")
		time.AfterFunc(time.Second, func() { lent.Add(-1) }) // its Ctrl+C can reach osm after it ended
		out.set(false)
		back()
		return err
	}
	os.Stdout.WriteString("\x1b[?2004h")                       // bracketed paste: a pasted multi-line text arrives as one input
	os.Stdout.WriteString("\x1b[22;0t\x1b[?1004h")             // keep the tab's title for the end; report when the user leaves the window
	os.Stdout.WriteString("\x1b[?1000h\x1b[?1002h\x1b[?1006h") // mouse reporting (SGR + motion): clicks expand, drags select
	cwd, _ := os.Getwd()
	winch, resize := make(chan os.Signal, 1), make(chan struct{}, 1)
	signal.Notify(winch, syscall.SIGWINCH)
	go func() {
		for range winch {
			select {
			case resize <- struct{}{}:
			default:
			}
		}
	}()
	return runChat(keys, out, chatOpts{Home: home, Cwd: cwd, Clone: cloneDir(), CfgPath: filepath.Join(home, ".osm", "config.json"), Choose: os.Getenv(config.WorkspaceEnv) == "", Modes: true,
		Kill: kill, JailHome: jailHome, Timeout: timeout, Quiet: 700 * time.Millisecond, Width: func() int { return term.Width(1) },
		Color: os.Getenv("NO_COLOR") == "", Resize: resize, Edit: edit})
}

// hidden: what the jail must not see. Your home: keys (~/.ssh, ~/.aws, ~/.gnupg), app configs, browser profiles,
// ~/.osm (API keys, past solves a known flag could be read back from). Other disks. All of /run: its sockets
// (docker.sock and libvirt-sock are root on the host for their groups, the session's ssh-agent signs with your
// keys) work with the network cut, and a read-only bind doesn't stop connect().
func hidden(home string) []string {
	return []string{home, "/media", "/mnt", "/run"}
}

// shown: what stays readable inside the hidden trees: the resolver config (/etc/resolv.conf links into /run, on WSL 2 to that one file),
// pip --user packages (pwntools) and the $PATH folders (~/.local/bin holds the trained helpers bf and xorbrute),
// so DNS and installed tools keep working, and what the programs osm knows need elsewhere in the home.
func shown(home string, hide []string) []string {
	out := []string{"/run/systemd/resolve", "/mnt/wsl/resolv.conf", filepath.Join(home, ".local", "lib")}
	for _, p := range filepath.SplitList(os.Getenv("PATH")) {
		for _, h := range hide {
			if strings.HasPrefix(p, h+"/") && !slices.Contains(out, p) {
				out = append(out, p)
				break
			}
		}
	}
	return append(out, toolFolders(home)...)
}

// pickFlag: the first accepted flag, one in the task's format (PREFIX{...}) first. An answer that quotes the
// ciphertext RVP{..} next to the decoded OSM{..} has both in tool output, so both pass the gate.
func pickFlag(found []evidence.Verdict, format string) (flag, proof string, rejected []string) {
	prefix, _, _ := strings.Cut(format, "{")
	for _, v := range found {
		switch {
		case !v.OK:
			rejected = append(rejected, v.Claim)
		case flag == "" || prefix != "" && strings.HasPrefix(v.Claim, prefix+"{") && !strings.HasPrefix(flag, prefix+"{"):
			flag, proof = v.Claim, v.ExecID
		}
	}
	return flag, proof, rejected
}

// jailEnv: python finds pip --user packages through PYTHONUSERBASE, since HOME in the jail is the jail's. It can't keep what it compiled
// there, so it would warn about the same old regular expressions each time. .NET otherwise makes a file of 2 TB, past the jail's limit;
// OpenBLAS (numpy, SageMath) takes memory for each processor, past the limit too.
func jailEnv(home string) []string {
	return []string{"PYTHONUSERBASE=" + filepath.Join(home, ".local"), "PYTHONWARNINGS=ignore::SyntaxWarning", "DOTNET_EnableWriteXorExecute=0", "NO_COLOR=1", "OPENBLAS_NUM_THREADS=4"}
}

// exposesHome: dir is /, your home, or a folder above it. As the jail's writable folder it would cover the hidden
// home (keys, ~/.osm's API keys and past solves) again, readable and writable.
func exposesHome(dir, home string) bool {
	return dir == "/" || strings.HasPrefix(home+"/", dir+"/")
}

// newRunDir makes a fresh run folder ~/.osm/runs/<time>[-N]. Mkdir is the check, so runs started in the same
// second (an eval running challenges in parallel) never share one.
func newRunDir(home string) (string, error) {
	base := filepath.Join(home, ".osm", "runs", time.Now().Format("20060102-150405"))
	if err := os.MkdirAll(filepath.Dir(base), 0o700); err != nil {
		return "", err
	}
	for i := 1; ; i++ {
		d := base
		if i > 1 {
			d = fmt.Sprintf("%s-%d", base, i)
		}
		err := os.Mkdir(d, 0o700)
		if err == nil {
			return d, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return "", err
		}
	}
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() { os.Exit(run()) }

func run() int {
	home, _ := os.UserHomeDir()
	endpoint := flag.String("endpoint", env("OSM_ENDPOINT", "http://127.0.0.1:8090/v1"), "OpenAI-compatible base URL: local llama-server (--jinja) or a hosted API (key in $OSM_API_KEY)")
	modelName := flag.String("model", os.Getenv("OSM_MODEL_NAME"), "model name (hosted APIs need it; llama-server ignores it)")
	dir := flag.String("dir", "", "challenge folder: the jail's working dir, the only writable folder")
	url := flag.String("url", "", "web challenge URL (the jail then gets network, to -scope only)")
	desc := flag.String("desc", "", "challenge description")
	cat := flag.String("cat", "misc", "challenge category (folder tasks)")
	flagFmt := flag.String("fmt", "", "flag format, e.g. 'OSM{...}' (default: any PREFIX{...})")
	task := flag.String("task", "", "the task prompt verbatim (instead of -desc/-cat/-fmt)")
	resume := flag.String("resume", "", "state.json of a run to resume")
	out := flag.String("out", "", "run folder for state.json + audit.jsonl (default ~/.osm/runs/<time>)")
	scopeList := flag.String("scope", "127.0.0.0/8,::1,localhost", "allowed targets: CIDRs, IPs, hostnames")
	maxSteps := flag.Int("max-steps", 10, "model turns with tool calls per attempt")
	attempts := flag.Int("attempts", 3, "fresh attempts when one ends without an accepted flag")
	maxCalls := flag.Int("max-calls", 60, "tool calls per task (hard cap)")
	maxTokens := flag.Int("max-tokens", 100000, "generated tokens per task (hard cap)")
	ctxSize := flag.Int("ctx", 16384, "the model's context window; without it, what a llama-server says")
	timeout := flag.Duration("timeout", 60*time.Second, "per command")
	noThink := flag.Bool("no-think", false, "thinking off (default: high)")
	blockRepeats := flag.Bool("block-repeats", false, "don't run a shell call that nearly repeats an earlier one")
	kill := flag.String("kill", filepath.Join(home, ".osm", "KILL"), "kill switch: while this file exists, agents stop")
	jailHome := flag.String("home", filepath.Join(home, ".osm_ctf_home"), "folder for the jail's homes, a fresh one per run")
	accountsFile := flag.String("accounts", "", "JSON file of test accounts, as config.json's \"accounts\": hunt for access bugs at -url instead of a flag")
	useCaido := flag.Bool("caido", false, "let the run read and record in the Caido connected with /caido connect")
	look := flag.Bool("look", false, "hunt at -url without changing anything: only GET requests; needs no -accounts, and what it finds are leads")
	review := flag.String("review", "", "read the source code in this folder, or the browser code of the app at this address, for security bugs, changing nothing; -desc says what to look at or what the program excludes; with -url (and -accounts) osm then tries each claim on that lab copy of the same code")
	graphOf := flag.String("graph", "", "show the recon map of this target as a graph, in a window or the browser, while it grows, until Ctrl-C")
	reconFor := flag.String("recon", "", "do recon on a domain, AS number or company name: public sources, and the target itself only as far as an explicit -scope allows")
	guess := flag.Bool("guess", false, "ask for usual addresses that nothing links to, such as staff lists (/rules guess in the chat); on this machine osm always may")
	allowChanges := flag.Bool("allow-changes", false, "with -accounts: let osm prove write bugs by changing one harmless text field of a test account and putting it back")
	goal := flag.String("goal", "", "work in rounds until this goal is reached, in the current folder; model and scope come from the chat's settings unless given")
	rounds := flag.Int("rounds", goalRounds, "with -goal: the most rounds")
	serve := flag.Bool("mcp", false, "be an MCP server on stdin/stdout for another agent (Claude Code, Codex, ...): it gives osm goals and guides it; with a job (-url, -dir, -accounts, ...) it gets that job's tools and does it itself, without a model of yours")
	ws := flag.String("w", os.Getenv(config.WorkspaceEnv), "the workspace to work in (default: the chat asks, everything else takes the one opened last)")
	agents := flag.Bool("agents", false, "let the model split the work between helper agents (up to 4 at a time)")
	saveLesson := flag.Bool("lesson", false, "save a lesson from the run (no prompt; ~/.osm/lessons)")
	ver := flag.Bool("version", false, "print the version and exit")
	flag.BoolVar(ver, "v", false, "print the version and exit (shorthand)")
	inst := flag.Bool("install-tools", false, "install the programs recon needs that are missing and exit; \"osm -install-tools all\" or names for others, \"exploitdb [FOLDER]\": the code of all public exploits")
	ctfTools := flag.Bool("ctf-tools", false, "show the programs for CTFs and install the missing ones, after a question; \"osm -ctf-tools pwn crypto\": only these categories")
	updTools := flag.Bool("update-tools", false, "update the programs osm can install and exit")
	upd := flag.Bool("update", false, "install the newest version of osm and exit")
	flag.Parse()
	given := map[string]bool{}
	flag.Visit(func(f *flag.Flag) { given[f.Name] = true })
	if *ver {
		fmt.Println("osm " + versionString())
		return 0
	}
	findTools()
	if cwd, _ := os.Getwd(); exposesHome(cwd, home) { // then the work folder is a scratch folder
		tools.HostPath(*jailHome)
	} else {
		tools.HostPath(cwd, *jailHome)
	}
	if *ctfTools {
		return toolsMain(false, strings.TrimSpace("ctf "+strings.Join(flag.Args(), " ")))
	}
	if *inst || *updTools {
		return toolsMain(*updTools, strings.Join(flag.Args(), " "))
	}
	if *upd {
		return updateMain()
	}
	fail := func(f string, a ...any) int { fmt.Fprintf(os.Stderr, "osm: "+f+"\n", a...); return 2 }

	if !tools.JailWorks() {
		return fail("the bubblewrap jail is not usable: run agent/setup.sh (it installs bubblewrap and prlimit, and adds " +
			"the AppArmor rule Ubuntu 24.04 needs). Not running model commands unconfined.")
	}
	net := *url != ""
	if *reconFor != "" {
		if *url != "" || *resume != "" || *task != "" || *accountsFile != "" || *look {
			return fail("-recon goes with -desc and -scope only; the investigation goes on by itself when you run it again")
		}
		net = given["scope"]
		if !given["max-steps"] {
			*maxSteps = reconSteps
		}
		if !given["max-calls"] {
			*maxCalls = reconCalls
		}
		*task = reconTask(*reconFor, *desc)
	}
	app := strings.HasPrefix(*review, "http://") || strings.HasPrefix(*review, "https://") // the browser code of an app that runs, instead of a folder
	if *review != "" {
		if app && *url == "" {
			*url, net = *review, true
		} else if app {
			return fail("-review with an address tries what it finds there: no -url")
		}
		if *resume != "" || *task != "" || *look || *dir != "" || *url == "" && *accountsFile != "" {
			return fail("-review goes with -desc, and with -url and -accounts to try what it finds on a lab copy of the same code")
		}
		if st, err := os.Stat(*review); !app && (err != nil || !st.IsDir()) {
			return fail("-review: %s is not a folder", *review)
		}
		if !given["max-steps"] {
			*maxSteps = reviewSteps
		}
		if !given["max-calls"] {
			*maxCalls = reviewCalls
		}
		if !given["ctx"] { // files are read whole: the more of them fit, the better
			if n := config.ServerWindow(context.Background(), config.Provider{Options: config.Options{BaseURL: *endpoint, APIKey: os.Getenv("OSM_API_KEY")}}, nil); n > 0 {
				*ctxSize = min(n, reviewCtx)
			}
		}
		if *task = appTask(*desc); !app {
			*dir, *task = *review, reviewTask(*desc)
		}
	}
	if *graphOf != "" {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if err := graph.Show(ctx, reconDir(home), *graphOf, graph.Chat{}, func(page string, _ bool) {
			fmt.Println("the graph, in a browser: " + page)
			if t := graph.Tunnel(page); t != "" {
				fmt.Println("osm runs on a server: first run this on your own computer and leave it open\n  " + t)
			}
			fmt.Println("Ctrl-C closes it")
		}); err != nil {
			return fail("-graph: %v", err)
		}
		return 0
	}
	if *ws == "" && *resume != "" { // a run goes on with the scope and the rules it began with
		*ws = runWorkspace(filepath.Dir(*resume))
	}
	if *ws != "" {
		if _, err := config.LoadIn(filepath.Join(home, ".osm", "config.json"), *ws); err != nil {
			return fail("%v", err)
		}
		os.Setenv(config.WorkspaceEnv, *ws)
	}
	if *dir == "" && *url == "" && *task == "" && *resume == "" && *goal == "" {
		if *serve {
			return mcpMain(home, *kill, *jailHome)
		}
		if *ws != "" { // the one opened last, from now on
			if err := config.Use(filepath.Join(home, ".osm", "config.json"), *ws); err != nil {
				return fail("%v", err)
			}
		}
		return chatMain(home, *kill, *jailHome, *timeout)
	}
	cfg, err := config.Load(filepath.Join(home, ".osm", "config.json")) // the program's rules hold here too
	if err != nil {
		return fail("%v", err)
	}
	os.Setenv(config.WorkspaceEnv, cfg.Open()) // it stays in this one, whatever the chat opens meanwhile
	apiKey := os.Getenv("OSM_API_KEY")
	g := &loop.Goal{} // the one that goes on, with -resume
	if *resume != "" {
		if old := loop.LoadGoal(filepath.Dir(*resume)); old != nil {
			if old.Status == "met" {
				return fail("that goal is reached already: %s", old.Goal)
			}
			g, *goal = old, old.Goal
		}
	}
	if *goal != "" {
		if net || *resume != "" && g.Round == 0 || *task != "" || *accountsFile != "" || *look || *rounds < 1 {
			return fail("-goal goes with -dir, -scope, -rounds and the model's flags only: name the target in the goal")
		}
		if !*serve && !given["endpoint"] && os.Getenv("OSM_ENDPOINT") == "" {
			_, id, p, n, err := cfg.Current()
			if err == nil {
				apiKey, err = p.Key()
			}
			if err != nil {
				return fail("model: %v (/models or /connect in the chat)", err)
			}
			if *endpoint = p.Options.BaseURL; !given["model"] {
				*modelName = id
			}
			if !given["ctx"] {
				*ctxSize = n
				if w := config.ServerWindow(context.Background(), p, nil); w > 0 && p.Models[id].Limit.Context == 0 {
					*ctxSize = w
				}
			}
		}
		if !given["scope"] {
			*scopeList = cfg.Scope
		}
		if !given["max-steps"] {
			*maxSteps = goalSteps
		}
		if !given["max-calls"] {
			*maxCalls = goalCalls
		}
		sc, err := scope.Parse(*scopeList)
		if err != nil {
			return fail("%v", err)
		}
		if why := outside(sc, *goal); why != "" {
			return fail("%s", why)
		}
		net = sc.Mentions(*goal)
		if cwd, _ := os.Getwd(); *dir == "" && !exposesHome(cwd, home) {
			*dir = cwd
		}
		*task = *goal
	}
	var st *blackboard.State
	var runDir string
	if *resume != "" {
		var err error
		if st, err = blackboard.Load(*resume); err != nil {
			return fail("resume: %v", err)
		}
		if len(st.Assets) == 0 {
			return fail("resume: %s has no target", *resume)
		}
		runDir, *dir = filepath.Dir(*resume), st.Assets[0]
		if *goal == "" {
			*scopeList = st.Scope
		} else { // the scope is what the user's settings say today
			st.Scope, st.Task = *scopeList, g.Goal+g.Added
		}
		if len(st.Assets) > 1 {
			*url, net = st.Assets[1], true
		}
	} else {
		runDir = *out
		if runDir == "" {
			d, err := newRunDir(home)
			if err != nil {
				return fail("%v", err)
			}
			runDir = d
			markRun(d, cfg.Open())
		}
		if *dir == "" {
			*dir = filepath.Join(runDir, "work") // a web task has no folder: a scratch one
		}
	}
	sc, err := scope.Parse(*scopeList)
	if err != nil {
		return fail("%v", err)
	}
	if *url != "" {
		if err := sc.CheckURL(*url); err != nil {
			return fail("target %s is outside -scope %s: %v", *url, sc, err)
		}
	}
	if net {
		if err := tools.NetJailWorks(); err != nil {
			return fail("the network sandbox is not usable, so the target can't be reached: %v", err)
		}
	}
	if *useCaido && cfg.Caido == nil {
		return fail("-caido: not connected yet: /caido connect in the chat")
	}
	var accounts map[string]tools.Account
	if *accountsFile != "" {
		if accounts, err = loadAccounts(*accountsFile, sc.String()); err != nil {
			return fail("-accounts: %v", err)
		}
		if *url == "" {
			return fail("-accounts needs -url")
		}
	}
	if *review != "" && *url != "" {
		if tools.Here(sc) { // a copy on this machine is there to be attacked
			*allowChanges = true
		}
		if *serve { // one agent does both halves
			*task += "\n\nThat was the first half, in which you only read. The second:\n" + labHow(*url, accounts, app)
		}
	}
	if *look {
		if *url == "" || *allowChanges {
			return fail("-look needs -url, and doesn't go with -allow-changes")
		}
		if accounts == nil {
			accounts = map[string]tools.Account{}
		}
	}
	if *goal != "" {
		accounts = cfg.Accounts
	}
	absDir, _ := filepath.Abs(*dir)
	if !exposesHome(absDir, home) {
		tools.HostPath(absDir)
	}
	absRun, _ := filepath.Abs(runDir)
	if exposesHome(absDir, home) || strings.HasPrefix(absRun+"/", absDir+"/") {
		return fail("-dir %s would make the run folder %s (state, audit) or your home writable from the jail", absDir, absRun)
	}
	for _, d := range []string{absDir, absRun, *jailHome} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return fail("%v", err)
		}
	}
	if st == nil {
		switch {
		case *task != "":
		case *look && len(accounts) == 0:
			*task = lookTask(*url, *desc)
		case accounts != nil:
			*task = huntTask(*url, *desc, accounts)
			if *allowChanges && strings.Contains(*task, "access-control") {
				*task += " Then look for writes: a PUT, PATCH or POST where one account can change another's data, proven with prove_change on a harmless text field."
			}
		case *url != "":
			*task = webTask(*url, *desc, *flagFmt) + backTask(sc)
		default:
			*task = folderTask(absDir, *desc, *cat, *flagFmt)
		}
		assets := []string{absDir}
		if *url != "" {
			assets = append(assets, *url)
		}
		st = blackboard.New(filepath.Join(absRun, "state.json"), *task, sc.String(), assets)
	}
	if *goal != "" { // nobody watches: what it breaks must be repairable
		if err := snapshot(absDir, filepath.Join(absRun, "checkpoints", fmt.Sprint(g.Round+1))); err != nil {
			fmt.Fprintf(os.Stderr, "osm: no copy of the work folder was made: %v\n", err)
		}
	}
	named := *goal == "" && !strings.Contains(st.Task, defaultFmt) // qwen_agent.py: a format the task names is kept as written
	if st.Status == "solved" {
		fmt.Fprintln(os.Stderr, "osm: this run is already solved")
	}

	al, err := audit.Open(filepath.Join(absRun, "audit.jsonl"), *kill)
	if err != nil {
		return fail("%v", err)
	}
	defer al.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if net && config.HostTools(ctx, config.Provider{Options: config.Options{BaseURL: *endpoint, APIKey: apiKey}}, nil) {
		return fail("the model server %s was started with llama-server's --tools: anything on this machine can run commands through it, so a web job could escape the sandbox. Restart it without --tools", *endpoint)
	}
	if !*serve && *goal == "" && *review == "" && !given["ctx"] {
		*ctxSize = cmp.Or(config.ServerWindow(ctx, config.Provider{Options: config.Options{BaseURL: *endpoint, APIKey: apiKey}}, nil), *ctxSize)
	}
	hide, outs := hidden(home), filepath.Join(*jailHome, "out")
	if err := os.MkdirAll(outs, 0o700); err != nil {
		return fail("%v", err)
	}
	spill, err := os.MkdirTemp(outs, filepath.Base(absRun)+"-") // the jail's own home, and long outputs, whole. Not shared: two -out folders may have the same name
	if err != nil {
		return fail("%v", err)
	}
	defer os.RemoveAll(spill)
	tl := &tools.Tools{Box: tools.Box{Dir: absDir, Home: spill, Hide: hide, Scratch: scratch(home), Show: append(shown(home, hide),
		filepath.Join(home, ".osm", "skills"), filepath.Join(home, ".osm", "lessons")), Env: jailEnv(home), Spill: spill, Net: net, Timeout: *timeout},
		Scope: sc, Watch: al.Watch, Extra: &tools.Extra{Kit: func(book string) string { return kit(home, book) }, Skills: filepath.Join(home, ".osm", "skills"), Lessons: filepath.Join(home, ".osm", "lessons"), Knowledge: filepath.Join(home, ".osm", "knowledge"),
			CVEDeck: tools.CVEDeck(home), ExploitDB: filepath.Join(home, ".osm", exploitDB),
			Memory: cfg.NotesFile(filepath.Join(home, ".osm", "config.json")), MCP: map[string]mcp.Server{}, Accounts: accounts,
			Headers: cfg.Headers, Rate: cfg.Rate, Callback: cfg.Callback, OneBug: cfg.OneBug, Guess: cfg.Guess || *guess, Done: cfg.Done,
			ReconDir: reconDir(home), ReconBase: os.Getenv("OSM_RECON_BASE")}, AllowChanges: *allowChanges}
	tl.Plan, tl.Extra.Look, tl.Extra.NoWrites = *look, *look, (accounts != nil || app) && !*allowChanges
	tl.Extra.Lab = len(accounts) == 0 && !*look && (*goal == "" || flagTalk.MatchString(*goal)) && tools.Here(sc)
	live := tl // tries a review's claims on the lab copy
	if app {
		who := append(sortedKeys(accounts), "anonymous")[0]
		fmt.Fprintf(os.Stderr, "osm: collecting the browser code of %s as %s\n", *url, who)
		if err := live.AppCode(ctx, who, *url); err != nil {
			return fail("-review: %v", err)
		}
	}
	if *review != "" {
		tl.Extra.Review, tl.Box.Fixed, tl.Box.Max = true, true, max(tools.MaxOut, min(*ctxSize/5, 24000))
		tl.Preload("read", "grep", "glob")
		if *url != "" && !*serve { // who reads gets no network and no accounts
			tl = live.Helper()
			tl.Box.Net, tl.Extra = false, &tools.Extra{Review: true}
		}
		if tl.Plan = !tl.Box.Net; *url != "" {
			live.Preload("prove_injection", "prove_callback", "prove_xss")
		}
	}
	if *look && tl.Extra.Rate == 0 { // a live site's bot protection shuts out a faster stranger; /rules rate N changes it
		tl.Extra.Rate = 1
	}
	tl.Extra.OnDone, tl.Extra.OnAbout = saveDone(filepath.Join(home, ".osm", "config.json")), saveAbout(filepath.Join(home, ".osm", "config.json"))
	if *goal != "" { // a goal works with what the chat would: the user's servers too
		tl.Extra.MCP, tl.Extra.HackerOne = servers(cfg)
		tl.Extra.Focus = cfg.Focus()
		tl.PreloadFocus()
		defer tl.Extra.Close()
	}
	if *useCaido {
		tl.Extra.Caido = openCaido(cfg, filepath.Join(home, ".osm", "config.json"))
	}
	if *reconFor != "" {
		if err := tl.Extra.OpenRecon(*reconFor); err != nil {
			return fail("-recon: %v", err)
		}
	}
	ask := st.Task
	var hows []string
	if *review == "" || *url == "" {
		hows = append(hows, tl.Offer(context.Background(), st.Task))
	}
	if *goal != "" {
		hows = append(hows, strings.TrimSpace(focusNote(cfg)))
	}
	if net && *review == "" {
		hows = append(hows, strings.TrimSpace(rulesNote(cfg.Target)))
	}
	if accounts == nil && *reconFor == "" && *review == "" && *goal == "" { // a CTF task
		hows = append(hows, filesKit(home, absDir, net))
	}
	for _, how := range hows {
		if how != "" && !strings.Contains(st.Task, how) { // -resume has it already
			if ask += "\n" + how; *goal == "" { // what a goal is checked against is the user's words alone
				st.Task = ask
			}
		}
	}
	sup := &supervisor.Supervisor{Dir: absDir, BlockRepeats: *blockRepeats, MaxCalls: *maxCalls, MaxTokens: *maxTokens,
		Lessons: lessonNames(filepath.Join(home, ".osm", "lessons")), Lists: func() string { return wordLists(home) }}
	status, answer := st.Status, ""
	draft, checked := "", false // a review's report before its check
	tried, lab := st, ""        // the log of the run that proves something, and what a review's claims came to on the lab copy
	wallSeconds := 0.0          // seconds in eng.Run; 0 when the run was already solved
	if status != "solved" {
		st.Status = "running"
		mc := &model.Client{URL: *endpoint, Key: apiKey, Model: *modelName,
			Busy: func(why string) { fmt.Fprintln(os.Stderr, "osm: "+term.Clean(why)) },
			HTTP: &http.Client{Timeout: 10 * time.Minute}} // a hung server can't block forever
		say := func(s string) { fmt.Fprintln(os.Stderr, "osm: "+term.Clean(s)) }
		least := 0
		*ctxSize, least = backups(cfg, mc, *ctxSize, net, func(_, _ string, p config.Provider) int { return config.ServerWindow(ctx, p, nil) }, say, say)
		eng := &loop.Engine{Model: mc, Tools: tl, State: st, Audit: al, Sup: sup,
			Cfg: loop.Config{Named: named, MaxSteps: *maxSteps, Attempts: *attempts, Ctx: *ctxSize, Effort: map[bool]string{true: "off", false: "high"}[*noThink], Log: loop.Text(os.Stderr)}}
		if *agents && !*serve {
			kinds := tools.Agents(filepath.Join(home, ".osm", "agents"))
			eng.Cfg.Delegate, eng.Cfg.Agents, eng.Cfg.AtOnce = true, kinds, cfg.AtOnce
			eng.Cfg.Models = agentModels(cfg, kinds, net, func(_, _ string, p config.Provider) int { return config.ServerWindow(ctx, p, nil) }, nil, mc.Next, least)
		}
		if accounts != nil || *reconFor != "" || *review != "" { // a hunt: no flag to push for, and a clean app has nothing to retry for
			eng.Cfg.NoFlagCheck, eng.Cfg.Attempts = true, 1
		}
		if *review != "" { // the report is one reply
			eng.Cfg.Reply = min(8192, *ctxSize/4)
		}
		if *goal != "" {
			eng.Cfg.NoFlagCheck, eng.Cfg.Reply, eng.Hooks = !flagTalk.MatchString(*goal), min(8192, *ctxSize/4), cfg.Hooks
			eng.Cfg.Inbox = guideReader(filepath.Join(absRun, guideFile), st.Task)
		}
		by := fmt.Sprintf("%s %s, context %d tokens", *endpoint, *modelName, *ctxSize)
		if *serve {
			by = "the agent that started osm -mcp"
		}
		fmt.Fprintf(os.Stderr, "osm %s\nosm: %s\nosm: model %s\nosm: run folder %s\n", versionString(), term.Clean(st.Task), by, absRun)
		t0, before := time.Now(), len(st.Execs)
		if *serve { // the agent at the other end is the model
			al.Write("start", map[string]any{"task": st.Task, "scope": st.Scope, "assets": st.Assets, "by": "mcp"})
			(&jobServer{eng: eng, job: ask, home: home}).serve(ctx, os.Stdin, os.Stdout)
			status = "unsolved"
			if len(proven(st.Findings)) > 0 {
				status = "solved"
			}
			st.Status, err = status, st.Save()
			al.Write("end", map[string]any{"status": status})
		} else if *goal != "" {
			g.Rounds, g.Prove = *rounds, needsProof(*goal)
			al.Write("start", map[string]any{"task": st.Task, "scope": st.Scope, "assets": st.Assets, "rounds": *rounds})
			_, eng.Answer, err = eng.Pursue(ctx, []model.Msg{{Role: "user", Content: ask}}, g)
			status, st.Status = g.Status, g.Status
			al.Write("end", map[string]any{"status": status, "rounds": g.Round})
			fmt.Fprintln(os.Stderr, "osm: "+term.Clean(g.Says()))
			if e := st.Save(); err == nil {
				err = e
			}
		} else if *review != "" {
			who := readers
			if app {
				who = appReaders
			}
			eng.Answer, err = readAll(ctx, eng, who)
		} else {
			status, err = eng.Run(ctx)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "osm: %v\n", err)
		}
		answer = eng.Answer
		if *review != "" && !*serve && answer != "" && ctx.Err() == nil && !al.Killed() { // whoever wrote a report believes it: a fresh conversation checks it
			fmt.Fprintln(os.Stderr, "osm: checking the reports' claims")
			c := &loop.Engine{Model: mc, Tools: tl, Audit: al, Cfg: eng.Cfg,
				State: blackboard.New(filepath.Join(absRun, "check.json"), checkTask(*desc, answer), st.Scope, st.Assets),
				Sup:   &supervisor.Supervisor{Dir: absDir, MaxCalls: *maxCalls, MaxTokens: *maxTokens}}
			if _, err := c.Run(ctx); err != nil {
				fmt.Fprintf(os.Stderr, "osm: the check failed, so the report is unchecked: %v\n", err)
			}
			if checked = c.Answer != ""; checked {
				draft, answer = answer, c.Answer
			}
		}
		if live != tl && answer != "" && ctx.Err() == nil && !al.Killed() {
			fmt.Fprintln(os.Stderr, "osm: trying the claims at "+*url)
			tried = blackboard.New(filepath.Join(absRun, "lab.json"), labTask(*desc, *url, answer, accounts, app), st.Scope, st.Assets)
			c := &loop.Engine{Model: mc, Tools: live, Audit: al, Cfg: eng.Cfg, State: tried,
				Sup: &supervisor.Supervisor{Dir: absDir, MaxCalls: *maxCalls, MaxTokens: *maxTokens}}
			if _, err := c.Run(ctx); err != nil {
				fmt.Fprintf(os.Stderr, "osm: trying the claims failed: %v\n", err)
			}
			lab = c.Answer
		}
		wallSeconds = time.Since(t0).Seconds()
		tl.Conclude(st.Task, answer)
		fmt.Fprintf(os.Stderr, "osm: done in %.1fs (%d steps)\n", wallSeconds, st.Steps)
		if left := eng.Coverage(before); left != "" && (len(accounts) > 0 || *reconFor != "") {
			fmt.Fprintln(os.Stderr, term.Clean(left))
		}
		lessons.RecordUse(filepath.Join(home, ".osm", "lessons"), st.Execs[before:], status == "solved")
		if *saveLesson && !*serve && status == "solved" {
			lessonsDir := filepath.Join(home, ".osm", "lessons")
			if text, unchanged, err := lessons.Generate(context.Background(), mc, lessonsDir, lessons.FromState(st), nil); err == nil {
				if unchanged {
					fmt.Fprintf(os.Stderr, "osm: lesson already covered, nothing new\n")
				} else if path, err := lessons.Write(lessonsDir, text, st.Path()); err == nil {
					fmt.Fprintf(os.Stderr, "osm: lesson saved %s\n", path)
				}
			} else {
				fmt.Fprintf(os.Stderr, "osm: lesson: %v\n", err)
			}
		}
	}

	if (*reconFor != "" || *review != "") && answer != "" { // there is nothing to solve: a report is success
		status = "done"
	}
	res := map[string]any{"version": versionString(), "status": status, "attempts": st.Attempt, "steps": st.Steps,
		"wall_s": wallSeconds, "state": filepath.Join(absRun, "state.json"), "audit": filepath.Join(absRun, "audit.jsonl")}
	if *reconFor != "" {
		res["report"], res["map"] = answer, tl.Extra.Recon.File()
	}
	if *goal != "" {
		delete(res, "attempts")
		res["report"], res["rounds"], res["proven"], res["missing"] = answer, g.Round, g.Proven, g.Missing
	} else if *review != "" {
		res["report"], res["checked"] = answer, checked
		if checked {
			res["draft"] = draft
		}
		if *url != "" {
			if res["findings"] = proven(tried.Findings); lab != "" {
				res["lab"] = lab
			}
			if p := writeReport(absRun, tried); p != "" {
				res["proven"] = p
			}
		}
	} else if accounts != nil {
		res["findings"] = proven(st.Findings)
		if *look {
			res["leads"] = answer
		}
		if p := writeReport(absRun, st); p != "" {
			res["report"] = p
		}
	} else {
		flagged, proof, rejected := pickFlag(st.Findings, *flagFmt)
		if flagged != "" {
			res["flag"], res["proof"] = flagged, proof
		}
		res["rejected"] = rejected
	}
	b, _ := json.Marshal(res)
	if *serve { // stdout is the other agent's
		fmt.Fprintln(os.Stderr, string(b))
	} else {
		fmt.Println(string(b))
	}
	switch status {
	case "solved", "done", "met":
		return 0
	case "unsolved", "unproven", "stuck", "limit":
		return 1
	}
	return 2
}
