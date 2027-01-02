package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"osm/internal/mcp"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"osm/internal/audit"
	"osm/internal/blackboard"
	"osm/internal/config"
	"osm/internal/graph"
	"osm/internal/lessons"
	"osm/internal/loop"
	"osm/internal/model"
	"osm/internal/recon"
	"osm/internal/report"
	"osm/internal/scope"
	"osm/internal/supervisor"
	"osm/internal/term"
	"osm/internal/tools"
)

// chatOpts: where things live and how the terminal looks. Width is asked on every redraw (window resizes).
type chatOpts struct {
	Home, Cwd, CfgPath, Kill, JailHome string
	Clone                              string // the git clone osm was built in, for updates; "" = none
	Timeout                            time.Duration
	Quiet                              time.Duration // a key this soon after a question doesn't answer it (early)
	Width                              func() int
	Color                              bool
	Resize                             <-chan struct{}         // the window changed size (SIGWINCH)
	Choose                             bool                    // ask first which workspace to work in
	Modes                              bool                    // and whether to work in the terminal, the browser or the graph's window
	Edit                               func(path string) error // hands the terminal to the user's editor on a file; nil = none
}

var commands = []term.Item{
	// a Detail's first [a|b N]: the options. Lowercase is typed as is (and colored, see hilite), capitals are filled in
	{Label: "/models", Detail: "pick the model"},
	{Label: "/fallback", Detail: "[MODEL ... | off]  models that take over when yours fails"},
	{Label: "/connect", Detail: "[PROVIDER]  add a provider: pick a known one (only its key is asked) or any server"},
	{Label: "/new", Detail: "start a fresh conversation"},
	{Label: "/clear", Detail: "a fresh conversation on an empty screen"},
	{Label: "/resume", Detail: "continue an earlier conversation"},
	{Label: "/retry", Detail: "send your last message again (after an error, a stop or a bad answer)"},
	{Label: "/compact", Detail: "keep what was said, drop tool output and thinking (no tokens)"},
	{Label: "/goal", Detail: "[max N | TEXT]  work in rounds until the goal is reached"},
	{Label: "/ctf", Detail: "[URL] [description]  solve the challenge in this folder, or at URL"},
	{Label: "/fast-hunt", Detail: "DOMAIN [wishes]  a quick hunt with a tool for each kind of bug"},
	{Label: "/recon", Detail: "[TARGET] [wishes]  map what belongs to a domain, AS number or \"company\" from public sources; bare: the map so far"},
	{Label: "/graph", Detail: "[TARGET]  osm in the browser, with a target's map as a live graph, or an empty one; again: closes it"},
	{Label: "/think", Detail: "[off|low|medium|high|xhigh]  reasoning effort (bare /think cycles)"},
	{Label: "/steps", Detail: "[N]  tool steps per message"},
	{Label: "/scope", Detail: "[TARGETS | file PATH | import PROGRAM]  what the agent may touch (replaces the list; !HOST leaves one out)"},
	{Label: "/mission", Detail: "[bounty|ctf|pentest|redteam|blueteam|dfir|malware|cloud|osint|ad|default off]  what the workspace is for"},
	{Label: "/workspace", Detail: "[NAME | new NAME | setup | show | delete NAME]  each target's scope, rules, chats"},
	{Label: "/accounts", Detail: "[add NAME | from ID NAME | private NAME VALUE | renew NAME COMMAND | forget NAME]  your test accounts on the target, to prove access bugs; from: a login in your Caido history"},
	{Label: "/mode", Detail: "[yolo|auto|ask|plan]  run every command, ask for those that may change something, ask for all, or only look"},
	{Label: "/plan", Detail: "<task>  look only: the agent reads and plans, changes nothing until you say yes"},
	{Label: "/tasks", Detail: "the agent's step list for this conversation"},
	{Label: "/findings", Detail: "what the agent proved (✓) or couldn't (✗), and the files it wrote"},
	{Label: "/btw", Detail: "<question>  side question on a snapshot of the conversation: answer inline, main thread untouched"},
	{Label: "/clip", Detail: "show the last copy (also in ~/.osm/clipboard.txt)"},
	{Label: "/context", Detail: "what fills the context window, part by part"},
	{Label: "/status", Detail: "version, model, mode, scope, context, folders, jail, MCP servers"},
	{Label: "/cost", Detail: "tokens this conversation sent and got back"},
	{Label: "/doctor", Detail: "check the setup: model server, key, jail, kill switch, clipboard, pentest tools"},
	{Label: "/copy", Detail: "copy the last answer"},
	{Label: "/skills", Detail: "human-written playbooks the agent can load (~/.osm/skills)"},
	{Label: "/lessons", Detail: "[forget NAME]  learned lessons (~/.osm/lessons), the agent's own writes"},
	{Label: "/memory", Detail: "[add text | forget N]  notes kept across sessions"},
	{Label: "/report", Detail: "[FILE]  the proven bugs as reports to send, straight from the evidence: .md, .json or .sarif"},
	{Label: "/writeup", Detail: "[FILE]  write a bug report or CTF writeup from the evidence"},
	{Label: "/export", Detail: "[FILE]  save the conversation as markdown, tool output whole"},
	{Label: "/jobs", Detail: "[stop N]  commands running in the background"},
	{Label: "/agents", Detail: "[N | stop N | max N]  the helpers the agent started: what each does and found (works during a job)"},
	{Label: "/checkpoint", Detail: "save a copy of the work folder"},
	{Label: "/undo", Detail: "[list | N]  put the work folder back as at a checkpoint"},
	{Label: "/hooks", Detail: "your scripts that check or log tool calls (config.json)"},
	{Label: "/rules", Detail: "[header NAME: VALUE | rate N | note TEXT | onebug | guess | done HOST BUG | callback ADDRESS | clear]  what the program asks: header, requests a second, rule in words, callbacks"},
	{Label: "/caido", Detail: "[connect | scope | off]  your Caido proxy: the agent reads your history there, its requests show up in it"},
	{Label: "/mcp", Detail: "[add rea|burp|shodan... | add NAME URL|COMMAND]  MCP servers"},
	{Label: "/tools", Detail: "the programs and tools the agent can use: installed, missing, version"},
	{Label: "/install-tools", Detail: "[all | NAME... | exploitdb [FOLDER]]  install what recon misses (all: the others in /tools; exploitdb: public exploits)"},
	{Label: "/ctf-tools", Detail: "[CATEGORY...]  programs for CTFs: shows them, installs the missing"},
	{Label: "/update-tools", Detail: "bring those programs to their newest version (in a terminal: osm -update-tools)"},
	{Label: "/update", Detail: "install the newest version of osm (in a terminal: osm -update)"},
	{Label: "/help", Detail: "list the commands"},
	{Label: "/exit", Detail: "quit"},
}

// examples: one real use per command, shown under it by /help.
var examples = map[string]string{
	"/graph":         "e.g. /graph acme.test, then open the address it prints in your browser",
	"/recon":         "e.g. a new program: /recon acme.test, then /scope for what it allows",
	"/fast-hunt":     "e.g. /scope acme.test *.acme.test first, then /fast-hunt acme.test",
	"/models":        "e.g. a hard target needs a bigger model: /models, pick it, Enter",
	"/fallback":      "e.g. a night hunt must survive a rate limit: /fallback local/qwen",
	"/connect":       "e.g. /connect openrouter, paste the key, then pick a model",
	"/new":           "e.g. the same target, another bug: /new (another target: /workspace)",
	"/clear":         "e.g. the screen is full of old scans: /clear (/resume brings it back)",
	"/retry":         "e.g. the model server dropped mid-scan: start it again, then /retry",
	"/findings":      "e.g. before writing the report: /findings, then /writeup",
	"/update":        "e.g. osm said a newer version is out: /update, then restart it",
	"/tools":         "e.g. a port scan finds nothing: /tools shows if naabu and nmap are there",
	"/update-tools":  "e.g. once a month: /update-tools",
	"/install-tools": "e.g. /tools shows naabu missing: /install-tools",
	"/ctf-tools":     "e.g. a CTF this weekend: /ctf-tools (only some of it: /ctf-tools pwn crypto)",
	"/doctor":        "e.g. every job fails at once: /doctor says what is missing",
	"/status":        "e.g. which model and scope am I on: /status",
	"/cost":          "e.g. on a paid API after a long hunt: /cost",
	"/copy":          "e.g. paste the agent's summary into your notes: /copy",
	"/export":        "e.g. keep the whole session with the report: /export h1-1234.md",
	"/resume":        "e.g. continue yesterday's recon on the same program: /resume",
	"/compact":       "e.g. the context is nearly full after long scans: /compact, then go on",
	"/goal":          "e.g. /goal write a parser for log.bin and a test that passes, then report",
	"/ctf":           "e.g. /ctf http://127.0.0.1:8080 login page, flag in the admin panel",
	"/think":         "e.g. a quick question that needs no reasoning: /think off",
	"/steps":         "e.g. a long recon that stops too early: /steps 30",
	"/scope":         "e.g. /scope *.acme.com acme.com !blog.acme.com, or /scope import h1:acme",
	"/mission":       "e.g. the logs of a break-in came: /mission dfir (every start: dfir default)",
	"/workspace":     "e.g. a second program: /workspace new shop, then /scope; back: /workspace acme",
	"/accounts":      "e.g. /accounts add alice, then bob: the agent tests what alice sees of bob's",
	"/rules":         "e.g. /rules header X-Bug-Bounty: yourname, then /rules rate 5",
	"/caido":         "e.g. /caido connect, browse the app as alice, then /accounts from ID alice",
	"/report":        "e.g. two leaks proven: /report acme.md, read it, send it",
	"/mode":          "e.g. /mode auto on a live target: reads run, changes ask first",
	"/tasks":         "e.g. see what the agent has left on a long engagement: /tasks",
	"/btw":           "e.g. mid-hunt: /btw why is robots.txt 200 but /flag 404?",
	"/clip":          "e.g. paste came up empty: /clip prints the last copy",
	"/context":       "e.g. replies slow down: /context shows what fills the window",
	"/skills":        "e.g. /skills lists playbooks; the agent loads one (idor, sqli) when the bug fits",
	"/lessons":       "e.g. /lessons forget disallow-robot when one goes stale",
	"/memory":        "e.g. /memory add staging needs the header X-Env: stage",
	"/writeup":       "e.g. after confirming a bug: /writeup idor-report.md for the HackerOne report",
	"/plan":          "e.g. /plan map the login flow of http://10.0.0.5 and say where to test",
	"/jobs":          "e.g. the agent started an ffuf scan in the background: /jobs, /jobs stop 1",
	"/agents":        "e.g. one of three helpers is stuck: /agents, /agents 2 to look, /agents stop 2",
	"/checkpoint":    "e.g. before letting the agent patch the exploit: /checkpoint",
	"/undo":          "e.g. the agent broke the working script: /undo puts the folder back",
	"/hooks":         "e.g. log every request the agent sends: an after hook on http_request",
	"/mcp":           "e.g. /mcp add rea, then ask: what key does ./crackme want?",
	"/help":          "e.g. /help plan shows one command",
	"/exit":          "e.g. /exit or Ctrl-D; the conversation stays for /resume",
}

// identity starts a plain conversation, and guide follows it: without it the model names its base model, and runs tools
// to explore before answering a greeting or a question it can answer.
const identity = "You are OSM, a security agent in the user's terminal. Answer directly and briefly; use tools only when the request needs them."

// flagTalk: a message about flags or CTFs (/ctf's tasks are). Only such conversations get answers questioned as
// flag claims, so a plain answer with "body{color:red}" isn't; a flag found in tool output is reported in any.
var flagTalk = regexp.MustCompile(`(?i)\b(flags?|ctf)\b`)

// portTalk: a question about what listens on this machine. Without a network the jail sees no port at all, and the
// model takes that for the answer.
var portTalk = regexp.MustCompile(`(?i)\b(ports?|listen(s|ing|ers?)?|localhost)\b`)

// huntTalk: a wish for a hunt, not a question about one.
var huntTalk = regexp.MustCompile(`(?i)\b(hunt|test|find|look for|check|scan|search)\b`)

// reportTalk: a wish for a bug report.
var reportTalk = regexp.MustCompile(`(?i)\b(bug|vuln\w*|security|hackerone|bugcrowd|pentest) (report|write-?up)\b|\breport (the|my|all|these|those) (bugs?|findings?)\b`)

// dupTalk: a question about reports that are there already, not a wish to write one.
var dupTalk = regexp.MustCompile(`(?i)\b(duplicates?|dupes?|disclosed|already reported|reported (before|already))\b`)

var urlRE = regexp.MustCompile(`https?://[^\s'"<>]+`)

// chat is one interactive session. Nothing reaches the model and no run folder exists until the first job.
type chat struct {
	o      chatOpts
	cfg    *config.Config
	scr    *term.Screen
	keys   chan term.Key
	kmu    sync.Mutex // guards shut (the reader closed keys at end of input) for the resize sends
	shut   bool
	line   term.Line
	cmds   term.List
	past   *term.List // while the input is "/word ...": what can follow, from the work so far
	pastOf string     // the command that list is for
	picked bool       // the arrows chose in it

	msgs []model.Msg // the conversation
	run  string      // its run folder ("" until the first job)
	from string      // the saved conversation it was resumed from, if any

	stopKey  string                      // what stopped the last job: Esc, Ctrl-C or the input ending
	mode     string                      // /mode: yolo, auto, ask or plan
	before   string                      // the mode plan mode returns to
	asks     chan chan bool              // a job's call waiting for the user's answer (job goroutine -> wait)
	askMu    sync.Mutex                  // one call asks at a time (a parallel batch asks from several goroutines)
	askTool  string                      // what the pending question is about
	askText  string                      // the call it asks for, whole
	askNo    int                         // which question it is: a click in the panel answers only the one it shows
	askAt    time.Time                   // when it was asked, or the last letter since that is no answer (early)
	changes  bool                        // request_as may change things on the target without asking, for this conversation
	answer   chan bool                   // the pending call's answer channel, nil when none
	eng      *loop.Engine                // nil until the conversation's first job
	extra    *tools.Extra                // the loadable tools, one per session
	noGraph  func()                      // closes the graph that /graph opened, nil when none is
	graphOf  string                      // whose graph that is
	panel    *panel                      // the panel in the browser, nil when it is closed
	menu     string                      // what takes the keys instead of the prompt, for the panel: aMenu, or a yes-or-no question
	choosing bool                        // it asks for the mission: the panel shows the cards
	viewed   *recon.Map                  // the investigation that /graph opened, not the user or the agent
	atWork   graph.Live                  // tells the graph what the agent does
	shared   atomic.Pointer[scope.Scope] // the scope, for the graph
	worksOn  atomic.Pointer[string]      // the target of the job's map
	news     string                      // what commands changed: the model gets it with the next message (tell)
	net      bool                        // the jail has network: the conversation named an in-scope target
	effort   string                      // off|low|medium|high|xhigh
	steps    int
	goalMax  int        // the most rounds a /goal takes
	pursue   int        // the next job is a goal of so many rounds; 0 = a plain message
	goOn     *loop.Goal // that goal, when it was begun before
	hunting  bool       // this conversation has accessHow
	steps0   int        // steps of the conversation before this message
	btws     []btwEntry // side questions, in memory only: answers never join c.msgs
	lastYank term.YankResult

	window map[string]int // context window per "provider/model": limit.context, else the server's /props

	reply    string          // the reply being streamed (job goroutine only)
	printed  int             // its rendered lines already on screen
	streamed bool            // the last reply was shown while generated, so its answer isn't printed again
	verdicts map[string]bool // flag -> verdict shown this conversation (a flag repeated later isn't re-announced)
	asked    map[string]bool // finding -> lesson offer already made (one prompt per find)
	queued   bool            // Enter was pressed during a job: the input line is sent when the job ends
	cl       *model.Client   // the last job's model with its fallbacks behind it: the status line names the one that answers

	life       context.Context              // ends with the session
	steer      bool                         // a job runs that takes what the user adds meanwhile
	added      []string                     // typed during the job, not at the model yet (under mu)
	mu         sync.Mutex                   // step, used, tps and phase are written by the job's goroutine
	phase      string                       // "thinking" or "writing" while a reply streams, else ""
	step, used int                          // current step; tokens in the context (last reply's prompt + generated)
	tps        float64                      // last reply's generation speed
	gen        int                          // bytes of the reply being streamed, thinking included
	win        int                          // the current model's context window, 0 = unknown
	spent      struct{ calls, in, out int } // this conversation's model calls and tokens, helpers included (/cost)
	again      struct {                     // for /retry
		msg, sent string // the last job's message, and what reached the model ("" if nothing did)
		rounds    int    // it was a goal
	}
	live []*liveRun // jailed commands running now, drawn under the history until their view replaces them

	vmu       sync.Mutex // views: the job's goroutine adds them while clicks toggle them
	views     []toolView // the conversation's tool events, expandable (Ctrl+O / Ctrl+B / Ctrl+N / click)
	sel       int        // index into views; -1 = none yet
	anchor    term.Pos   // where the left button went down (a drag selects from here)
	dragging  bool
	mouseOff  bool       // Ctrl+T: the terminal owns the mouse (its selection, Ctrl+Shift+C/V)
	notice    string     // the last copy's note, on the status line until the next key
	wishedFor string     // the task that the graph has put on the input line: another one may replace it
	askLine   int        // the pending question's button line in the history (its buttons take clicks)
	turns     []int      // your messages' lines in the history, for Alt+Up / Alt+Down (under vmu, like views)
	sideMu    sync.Mutex // /findings reads it during a job
	side      sidePanel
}

// toolView: one tool event, kept whole for expansion. start/span locate its lines in the
// screen's history, so a toggle splices the block in place (no duplicate copies) and a
// mouse click maps back to the header or the "more" line by index.
type toolView struct {
	start, span int
	n           int
	in          string // indent: "  " for a helper's call (/agents N), "" otherwise
	tool        string
	input       string
	out         []string
	open        bool
	more        bool         // its last line starts with the ▴ that collapses it (open and longer than the closed view)
	cmd         []string     // run_shell's command, whole: shown as Bash(command), colored
	lang        string       // the output's language when known (a file's extension, json): colored, not gray
	res         tools.Result // how it went: run_shell's header shows ✓ or ✗ exit N, and the time it took
	mark        bool         // the selected view (Ctrl+O toggles it): its ● is drawn reversed
}

func runChat(in io.Reader, out io.Writer, o chatOpts) int {
	cfg, err := config.Load(o.CfgPath)
	if err != nil {
		fmt.Fprintf(out, "osm: %v\n", err)
		return 2
	}
	c := &chat{o: o, cfg: cfg, scr: term.NewScreen(out, o.Color), keys: make(chan term.Key, 64),
		line: term.Line{Prompt: "> "}, cmds: term.List{Items: commands}, effort: "high", steps: 10, goalMax: goalRounds, asked: map[string]bool{},
		mode: "yolo", asks: make(chan chan bool), extra: &tools.Extra{Kit: func(book string) string { return kit(o.Home, book) }, Skills: filepath.Join(o.Home, ".osm", "skills"), Lessons: filepath.Join(o.Home, ".osm", "lessons"), Knowledge: filepath.Join(o.Home, ".osm", "knowledge"),
			CVEDeck: tools.CVEDeck(o.Home), ExploitDB: filepath.Join(o.Home, ".osm", exploitDB),
			ReconDir: reconDir(o.Home), ReconBase: os.Getenv("OSM_RECON_BASE"), Caido: openCaido(cfg, o.CfgPath)}}
	c.extra.MCP, c.extra.HackerOne = servers(cfg)
	c.useTarget()
	c.extra.OnDone, c.extra.OnAbout = saveDone(o.CfgPath), saveAbout(o.CfgPath)
	defer c.extra.Close() // the MCP servers osm started
	c.extra.OnCall = c.tellGraph
	defer c.closePanel()
	c.o.Width = contentWidth(o.Width) // on a wide terminal, the side panel takes the right of it
	c.scr.Width, c.scr.Full = c.o.Width, o.Width
	c.scr.SetSide(c.sideLines())
	c.scr.Open()        // the alternate screen: osm owns every row, clicks map exactly
	defer c.scr.Close() // back to the normal screen, with the conversation printed there
	life, end := context.WithCancel(context.Background())
	defer end()
	c.life = life
	done := make(chan struct{})
	defer close(done)
	go c.read(in, done)
	if o.Resize != nil {
		go func() {
			for {
				select {
				case <-o.Resize:
					c.kmu.Lock()
					if !c.shut {
						select { // never block: a full queue redraws anyway
						case c.keys <- term.Key{Code: term.Resize}:
						default:
						}
					}
					c.kmu.Unlock()
				case <-done:
					return
				}
			}
		}()
	}
	defer c.endConversation()
	c.line.History = loadHistory(c.histPath())
	if o.Choose && !c.firstWorkspace() {
		c.scr.Bottom(nil, 0)
		return 0
	}
	c.scr.Print(c.scr.Style(term.Bold, "OSM "+versionString()) + c.scr.Style(term.Dim, " · "+c.modelName()+" · "+c.dirName()+" · /help for commands"))
	if c.o.Clone != "" && !c.cfg.NoUpdateCheck {
		go c.checkUpdate()
	}
	for {
		text, ok := c.prompt()
		if !ok {
			c.scr.Bottom(nil, 0)
			return 0
		}
		c.addHistory(text)
		if strings.HasPrefix(text, "!") {
			c.shell(strings.TrimSpace(text[1:]))
			continue
		}
		if name, _, _ := strings.Cut(text, " "); isCommand(name) || strings.HasPrefix(name, "/") && !strings.Contains(name[1:], "/") {
			if !c.command(text) {
				c.scr.Bottom(nil, 0)
				return 0
			}
			continue
		}
		if strings.TrimSpace(text) != "" && !c.runWhat(text) {
			if c.msgs == nil { // plain chat (not /ctf, which keeps the trained wording): who it is, and to answer directly
				c.msgs = []model.Msg{c.system()}
			}
			c.job(text)
		}
	}
}

// read turns terminal input into keys until EOF or the session ends.
func (c *chat) read(in io.Reader, done <-chan struct{}) {
	defer func() {
		c.kmu.Lock()
		c.shut = true
		close(c.keys)
		c.kmu.Unlock()
	}()
	var d term.Decoder
	buf := make([]byte, 4096)
	for {
		n, err := in.Read(buf)
		for _, k := range d.Feed(buf[:n]) {
			if k.Code == term.LightBg { // the terminal's answer to the screen's background query
				c.scr.Light()
				continue
			}
			if k.Code == term.FocusIn || k.Code == term.FocusOut {
				c.scr.Focus(k.Code == term.FocusIn)
				continue
			}
			select {
			case c.keys <- k:
			case <-done:
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// prompt edits one input line. ok=false: the user quit (Ctrl-D, Ctrl-C twice, end of input).
func (c *chat) prompt() (text string, ok bool) {
	armed := false                          // Ctrl-C once on an empty line arms; twice quits
	if left := c.takeAdded(); left != nil { // the job ended before a step could take it: the next message
		text = strings.Join(left, "\n")
		c.echo(text)
		return text, true
	}
	if c.queued {
		c.queued = false
		if c.line.Handle(term.Key{Code: term.Enter}) {
			return c.submit()
		}
	}
	c.drawPrompt()
	for k := range c.keys {
		if k.Code == term.Resize {
			c.drawPrompt()
			continue
		}
		switch {
		case k.Code == term.CtrlD && c.line.Text() == "":
			return "", false
		case k.Code == term.CtrlC:
			if c.copySelection() {
				// copied the highlighted text; Ctrl+C keeps its usual meaning otherwise
			} else if c.line.Text() != "" {
				c.line.Set("")
			} else if armed {
				return "", false
			} else {
				armed = true
				c.scr.Print(c.scr.Style(term.Dim, "(Ctrl-C again to quit)"))
			}
			c.drawPrompt()
			continue
		}
		switch k.Code {
		case term.Wish, term.Start:
			if c.wished(k) {
				c.notice = ""
				return c.submit()
			}
			c.drawPrompt()
			continue
		case term.Run: // what stands on the input line stays there
			c.notice = ""
			c.echo(k.Text)
			return k.Text, true
		case term.Open:
			c.openAt(k.X)
			continue
		}
		armed = false
		if k.Code != term.RClick && k.Code != term.DragMove && k.Code != term.DragEnd {
			c.notice = "" // the copy note lasts until the next key or click
		}
		switch k.Code { // tool-view navigation: not text keys, never reach the input line
		case term.CtrlT:
			c.toggleMouse()
			c.drawPrompt()
			continue
		case term.CtrlV:
			c.paste()
			c.drawPrompt()
			continue
		case term.CtrlF:
			c.find()
			c.drawPrompt()
			continue
		case term.CtrlG:
			c.editLine()
			c.drawPrompt()
			continue
		case term.CtrlR: // an earlier input back on the line, to change or send again
			items := make([]term.Item, 0, len(c.line.History))
			for i := len(c.line.History) - 1; i >= 0; i-- {
				items = append(items, term.Item{Label: term.Cut(strings.Join(strings.Fields(c.line.History[i]), " "), 90), Value: c.line.History[i]})
			}
			if pick := c.pick(&term.List{Title: "Your earlier inputs", Note: "Type to filter.", Items: items}); pick != nil {
				c.line.Set(pick.Value)
			}
			c.drawPrompt()
			continue
		case term.MsgUp, term.MsgDn:
			c.jump(map[bool]int{true: -1, false: 1}[k.Code == term.MsgUp])
			c.drawPrompt()
			continue
		case term.CtrlO:
			c.toggleView(-1)
			c.drawPrompt()
			continue
		case term.CtrlB:
			c.navView(-1)
			c.drawPrompt()
			continue
		case term.CtrlN:
			c.navView(1)
			c.drawPrompt()
			continue
		case term.Click:
			c.clickView(k.X, k.Y)
			c.drawPrompt()
			continue
		case term.RClick:
			c.rightClick(k.X, k.Y)
			c.drawPrompt()
			continue
		case term.DragMove:
			c.dragTo(k.X, k.Y)
			continue
		case term.DragEnd:
			c.release(k.X, k.Y)
			c.drawPrompt()
			continue
		case term.WheelUp, term.WheelDn, term.PageUp, term.PageDn:
			c.scroll(k.Code)
			c.drawPrompt()
			continue
		}
		if l, sel := c.suggestion(); sel != nil && l == c.past {
			cmd, arg, _ := strings.Cut(c.line.Text(), " ")
			arg = strings.TrimSpace(arg)
			whole := slices.ContainsFunc(l.Items, func(it term.Item) bool { return strings.EqualFold(it.Value, arg) })
			switch {
			case whole: // typed in full, or recalled from history: as it is
			case k.Code == term.Up, k.Code == term.Down:
				l.Handle(k)
				c.picked = true
				c.drawPrompt()
				continue
			case k.Code == term.Enter && cmd == "/graph":
				c.line.Set(cmd + " " + sel.Value)
			case k.Code == term.Tab, k.Code == term.Enter && (c.picked || arg == "" && cmd == "/fast-hunt"): // seen on the line first; the next Enter sends it
				c.line.Set(cmd + " " + sel.Value)
				c.drawPrompt()
				continue
			}
		} else if sel != nil {
			switch k.Code {
			case term.Up, term.Down:
				if !isCommand(c.line.Text()) { // a whole command (recalled from history) leaves the arrows to history
					c.cmds.Handle(k)
					c.drawPrompt()
					continue
				}
			case term.Tab:
				c.line.Set(sel.Label + " ")
				c.drawPrompt()
				continue
			case term.Enter:
				if c.line.Text() != sel.Label && !isCommand(c.line.Text()) {
					c.line.Set(sel.Label)
				}
			}
		}
		if c.line.Handle(k) {
			return c.submit()
		}
		c.drawPrompt()
	}
	return "", false
}

// submit echoes the input line into the scrollback and empties it.
func (c *chat) submit() (string, bool) {
	text := c.line.Text()
	c.line.Set("")
	c.echo(text)
	return text, true
}

// takeAdded empties what the user typed during the job.
func (c *chat) takeAdded() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	a := c.added
	c.added = nil
	return a
}

// echo shows a message of the user's in the history.
func (c *chat) echo(text string) {
	c.scr.Follow()                           // a new message: back to the live tail
	body, sh := strings.CutPrefix(text, "!") // your own shell command, colored like the agent's
	h := term.NewHighlighter("sh")
	var echo []string
	for i, l := range strings.Split(body, "\n") { // a line each: Alt+Enter makes messages of several
		p := "  "
		if i == 0 {
			p = "> " + map[bool]string{true: "!"}[sh]
		}
		if sh {
			echo = append(echo, c.scr.Style(term.Bold, p)+c.scr.Code(h, l, 0))
		} else {
			echo = append(echo, c.scr.Style(term.Bold, p)+c.hilite(term.Bold, l, i == 0))
		}
	}
	c.vmu.Lock() // turns move with the views' splices, which happen under vmu
	c.scr.Print("")
	c.turns = append(c.turns, c.scr.Print(echo...))
	c.vmu.Unlock()
}

func isCommand(s string) bool {
	if _, ok := aliases[s]; ok {
		return true
	}
	for _, it := range commands {
		if it.Label == s {
			return true
		}
	}
	return false
}

// isOption: command cmd takes word as its first option; last: nothing follows it.
func isOption(cmd, word string, last bool) bool {
	if cmd == "/think" { // it knows more names than its Detail: on, none, HIGH
		_, ok := model.NormalizeEffort(word)
		return ok && last
	}
	i := slices.IndexFunc(commands, func(it term.Item) bool { return it.Label == cmd })
	if i < 0 || !strings.HasPrefix(commands[i].Detail, "[") {
		return false
	}
	opts, _, _ := strings.Cut(commands[i].Detail[1:], "]")
	for _, o := range strings.Split(opts, "|") {
		f := strings.Fields(o)
		if len(f) == 1 && !last { // takes nothing after it: "/mode ask me" is an error
			continue
		}
		if n, err := strconv.Atoi(word); f[0] == word && word == strings.ToLower(word) || f[0] == "N" && err == nil && n > 0 {
			return true
		}
	}
	return false
}

// hilite colors osm's commands in a line of a message, and the option after one when the command takes it. Only a
// command that starts the message runs; elsewhere it is a mention, so words may follow its option.
func (c *chat) hilite(base term.Style, line string, start bool) string {
	var b strings.Builder
	cmd, runs := "", false // the command just before this word
	for line != "" {
		n := strings.IndexAny(line, " ↵") // View shows a line break as ↵
		if n == 0 {
			_, n = utf8.DecodeRuneInString(line)
			b.WriteString(c.scr.Style(base, line[:n]))
			line = line[n:]
			continue
		} else if n < 0 {
			n = len(line)
		}
		word := line[:n]
		line = line[n:]
		st := base
		switch {
		case isCommand(word):
			st, cmd, runs = term.Cyan, cmp.Or(aliases[word], word), start
		case cmd != "":
			if isOption(cmd, word, !runs || strings.TrimSpace(line) == "") {
				st = term.Green
			}
			cmd = ""
		}
		start = false
		b.WriteString(c.scr.Style(st, word))
	}
	return b.String()
}

// typed: the input line as drawn, its commands colored. A "!" line is for the shell: left alone.
func (c *chat) typed(w int) (rows []string, row, col int) {
	rows, row, col = c.line.Rows(w)
	if strings.HasPrefix(c.line.Text(), "!") {
		return rows, row, col
	}
	for i, r := range rows {
		n := len(c.line.Prompt) // later rows are indented as far
		rows[i] = r[:n] + c.hilite(term.Plain, r[n:], strings.HasPrefix(r, c.line.Prompt))
	}
	return rows, row, col
}

// suggestion: while the input is a "/word" with no space yet, the highlighted matching command; after that, the
// highlighted match from the work so far. And the list it is from.
func (c *chat) suggestion() (*term.List, *term.Item) {
	t := c.line.Text()
	if cmd, arg, ok := strings.Cut(t, " "); ok && isCommand(cmd) && !strings.Contains(arg, "\n") {
		arg = strings.TrimSpace(arg)
		if c.past == nil || c.pastOf != cmd { // read once, not at every key
			c.past, c.pastOf, c.picked = &term.List{Items: c.earlier(cmp.Or(aliases[cmd], cmd))}, cmd, false
			c.past.Start()
		}
		if c.past.Filter.Text() != arg {
			c.past.Filter.Set(arg)
			c.past.Start()
			c.picked = false
		}
		return c.past, c.past.Selected()
	}
	c.past = nil
	if !strings.HasPrefix(t, "/") || strings.ContainsAny(t, " \n") {
		return nil, nil
	}
	c.cmds.Filter.Set(strings.TrimPrefix(t, "/"))
	return &c.cmds, c.cmds.Selected()
}

func (c *chat) drawPrompt() {
	c.publish(false)
	w := c.o.Width()
	lines, row, col := c.typed(w)
	if from, sel := c.suggestion(); sel != nil {
		for _, l := range from.Lines(w, 8)[1:] {
			st := term.Dim
			if strings.HasPrefix(l, "  › ") {
				st = term.Cyan
			}
			lines = append(lines, c.scr.Style(st, l))
		}
	}
	c.mu.Lock()
	used, win, tps := c.used, c.win, c.tps
	c.mu.Unlock()
	ps := []piece{c.modeBadge(), {term.Dim, c.answering()}}
	if win > 0 { // ctx ▰▰▰▱▱▱▱▱ 38% 12.3k/32k: green, yellow from 60%, red from 85%
		pct := min(100, used*100/win)
		bar := strings.Repeat("▰", (pct+6)/13) + strings.Repeat("▱", 8-(pct+6)/13)
		st := map[bool]term.Style{true: term.Green, false: term.Yellow}[pct < 60]
		if pct >= 85 {
			st = term.Red
		}
		ps = append(ps, piece{st, fmt.Sprintf("ctx %s %d%%", bar, pct)}, piece{term.Dim, kilo(used) + "/" + kilo(win)})
	} else {
		ps = append(ps, piece{term.Dim, "ctx " + kilo(used) + " tokens"})
	}
	if tps > 0 {
		ps = append(ps, piece{term.Dim, fmt.Sprintf("%.0f t/s", tps)})
	}
	ps = append(ps, c.workspacePiece()...)
	if sc := strings.Fields(strings.ReplaceAll(c.cfg.Scope, ",", " ")); len(sc) > 0 {
		ps = append(ps, piece{term.Dim, "scope " + sc[0] + map[bool]string{true: fmt.Sprintf(" +%d", len(sc)-1), false: ""}[len(sc) > 1]})
	}
	ps = append(ps, piece{term.Dim, c.dirName()}) // last: the longest part, cut first on a narrow terminal
	lines = append(lines, c.pieces(w, ps...))
	c.scr.BottomAt(append([]string{""}, lines...), row+1, col) // the blank line stands during a job too: nothing jumps
}

// piece: one part of a status line, in its own color.
type piece struct {
	st term.Style
	s  string
}

// pieces joins a status line with " · ", after the copy note or scroll marker; too wide, the last parts are cut
// (then dropped) first.
func (c *chat) pieces(w int, ps ...piece) string {
	if st := strings.TrimSuffix(c.status(), " · "); st != "" {
		ps = append([]piece{{term.Dim, st}}, ps...)
	}
	width := func(ps []piece) int {
		n := 0
		for _, p := range ps {
			n += term.StrWidth(p.s) + 3
		}
		return n - 3
	}
	for len(ps) > 1 && width(ps) > w {
		last := &ps[len(ps)-1]
		if room := w - (width(ps) - term.StrWidth(last.s)); room >= 12 {
			last.s = term.Cut(last.s, room)
			break
		}
		ps = ps[:len(ps)-1]
	}
	var b strings.Builder
	for i, p := range ps {
		if i > 0 {
			b.WriteString(c.scr.Style(term.Dim, " · "))
		}
		b.WriteString(c.scr.Style(p.st, term.Cut(p.s, w)))
	}
	return b.String()
}

// workspacePiece: the open workspace, nothing without one.
func (c *chat) workspacePiece() []piece {
	if c.cfg.Open() == "" {
		return nil
	}
	return []piece{{term.Cyan, "workspace " + c.cfg.Open() + " (" + about(c.cfg) + ")"}}
}

// modeBadge: the /mode, loud when commands run without asking.
func (c *chat) modeBadge() piece {
	st := map[string]term.Style{"yolo": term.Red, "auto": term.Yellow, "ask": term.Green, "plan": term.Cyan}[c.mode]
	return piece{cmp.Or(st, term.Dim), strings.ToUpper(c.mode)}
}

// nLines: "1 line", "5 lines".
func nLines(n int) string {
	return strconv.Itoa(n) + map[bool]string{true: " line", false: " lines"}[n == 1]
}

// took: 0.3s, 12s, 4m05s.
func took(d time.Duration) string {
	switch {
	case d < 10*time.Second:
		return fmt.Sprintf("%.1fs", d.Seconds())
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	return fmt.Sprintf("%dm%02ds", int(d.Minutes()), int(d.Seconds())%60)
}

// kilo: 950 -> "950", 1640 -> "1.6k" (the hint shows real tokens, not a percent of a window osm may not know).
func kilo(n int) string {
	if n < 1000 {
		return strconv.Itoa(n)
	}
	return strconv.FormatFloat(float64(n)/1000, 'f', 1, 64) + "k"
}

// say prints a message, a history line per line of it: a newline inside a line would reach the terminal raw.
func (c *chat) say(st term.Style, s string) {
	var ls []string
	for _, l := range strings.Split(s, "\n") {
		ls = append(ls, c.scr.Style(st, l))
	}
	c.scr.Print(ls...)
}

// command runs one slash command; false = quit. A first word with a "/" inside (/tmp/chal/x ...) is a path, so
// such a message is a job, not an unknown command.
func (c *chat) command(text string) bool {
	name, arg, _ := strings.Cut(text, " ")
	arg = strings.TrimSpace(arg)
	name = cmp.Or(aliases[name], name)
	switch name {
	case "/exit":
		return false
	case "/clear":
		c.clear()
	case "/status":
		c.showStatus()
	case "/cost":
		c.cost()
	case "/copy":
		c.copyAnswer()
	case "/export":
		c.export(arg)
	case "/retry":
		c.retry()
	case "/findings":
		c.findings()
	case "/doctor":
		c.doctor()
	case "/tools":
		c.showTools()
	case "/install-tools":
		c.installTools(false, arg)
	case "/ctf-tools":
		c.installTools(false, "ctf "+arg)
	case "/update-tools":
		c.installTools(true, "")
	case "/update":
		c.update()
	case "/help":
		c.help(arg)
	case "/context":
		if len(c.msgs) == 0 {
			c.say(term.Dim, "nothing sent yet")
			break
		}
		var schema json.RawMessage
		if c.eng != nil && !c.steer { // a running job may be loading tools
			schema = c.eng.Schema()
		}
		c.mu.Lock()
		used, win := c.used, c.win
		c.mu.Unlock()
		c.say(term.Plain, strings.Join(contextReport(c.msgs, schema, used, win), "\n"))
	case "/skills": // human-written playbooks only; learned lessons have their own /lessons
		sk := c.extra.Offered()
		if len(sk) == 0 {
			c.say(term.Dim, "no playbooks yet: put one in ~/.osm/skills/<name>/SKILL.md (first line: what it's for); agent/setup.sh installs the bundled ones")
		}
		nw := 0
		for _, s := range sk {
			nw = min(max(nw, len(s.Name)), 24)
		}
		for _, s := range sk { // one line each: with 87 bundled, wrapped descriptions bury the names
			c.say(term.Plain, term.Cut(fmt.Sprintf("  %-*s %s", nw, s.Name, s.Desc), c.o.Width()))
		}
	case "/lessons":
		if name, ok := strings.CutPrefix(arg, "forget "); ok && strings.TrimSpace(name) != "" {
			c.skillsForget(strings.TrimSpace(name))
		} else {
			ms := lessons.List(c.extra.Lessons)
			stats := lessons.LoadStats(c.extra.Lessons)
			stale := map[string]bool{}
			for _, k := range lessons.Stale(stats) {
				stale[k] = true
			}
			if len(ms) == 0 {
				c.say(term.Dim, "no lessons yet: answer y to 'save how this was found as a lesson?' after a verified find")
			}
			for _, m := range ms {
				line := fmt.Sprintf("  %-16s %-10s %s", m.Name, cmp.Or(m.Date, "-"), m.Desc)
				if s := stats[lessons.NormalizeKind(m.Name)]; s != nil {
					line += fmt.Sprintf("  [used %d · solved %d · last %s]", s.Loaded, s.Solved, s.Last)
				}
				if stale[lessons.NormalizeKind(m.Name)] {
					line += "  STALE?"
				}
				c.say(term.Plain, line)
			}
			if len(ms) > 0 {
				c.say(term.Dim, "agent-written lessons in ~/.osm/lessons; /lessons forget NAME deletes one (bad lessons poison later hunts)")
			}
		}
	case "/memory":
		c.memory(arg)
	case "/jobs":
		c.jobs(arg)
	case "/agents":
		c.agents(arg)
	case "/checkpoint":
		if c.eng == nil {
			c.say(term.Dim, "no work folder yet: run a job first")
		} else if n, err := c.checkpoint(); err != nil {
			c.say(term.Red, "no checkpoint: "+err.Error())
		} else {
			c.say(term.Dim, fmt.Sprintf("checkpoint %d saved", n))
		}
	case "/undo":
		c.undo(arg)
	case "/mcp":
		c.mcp(arg)
	case "/hooks":
		n := 0
		for _, when := range []string{"before", "after"} {
			for _, h := range c.cfg.Hooks[when] {
				c.say(term.Plain, fmt.Sprintf("  %-6s %-16s %s", when, h.Tool, h.Run))
				n++
			}
		}
		if n == 0 {
			c.say(term.Dim, `no hooks. A before hook blocks a call unless it exits 0; an after hook's output is shown to the agent. Each gets {"tool","input"} (plus "output" after) on stdin:`+"\n"+
				`  "hooks": {"before": [{"tool": "run_shell", "run": "~/bin/check.sh"}], "after": [{"tool": "*", "run": "..."}]}`+"\n"+
				"add them to ~/.osm/config.json, then /new")
		}
	case "/report":
		c.report(arg)
	case "/writeup":
		c.writeup(arg)
	case "/btw":
		c.btw(arg)
	case "/clip":
		c.clip()
	case "/tasks":
		l := ""
		if c.eng != nil {
			l = c.eng.State.TaskList()
		}
		c.say(term.Plain, cmp.Or(l, "no task list yet"))
	case "/models":
		c.models("")
	case "/connect":
		c.connect(arg)
	case "/new":
		c.endConversation()
		c.say(term.Dim, "new conversation")
	case "/goal":
		c.goal(arg)
	case "/ctf":
		c.ctf(arg)
	case "/recon":
		c.recon(arg)
	case "/fast-hunt":
		c.fastHunt(arg)
	case "/graph":
		c.graph(arg)
	case "/resume":
		c.resume()
	case "/compact":
		n := len(c.msgs)
		c.msgs = compact(c.msgs)
		if len(c.msgs) == n {
			c.say(term.Dim, "nothing to compact")
			break
		}
		c.mu.Lock()
		c.used = chars(c.msgs) / 4 // an estimate until the next reply reports the real count
		c.mu.Unlock()
		c.say(term.Dim, fmt.Sprintf("compacted: %d messages -> %d (tool calls, their output and thinking dropped)", n, len(c.msgs)))
	case "/fallback":
		c.fallback(arg)
	case "/think":
		switch {
		case arg == "":
			for i, e := range model.Efforts { // bare /think: cycle up, wrap to off
				if e == c.effort {
					c.effort = model.Efforts[(i+1)%len(model.Efforts)]
					break
				}
			}
		case arg == "on":
			c.effort = "high"
		default:
			if e, ok := model.NormalizeEffort(arg); ok {
				c.effort = e
			} else {
				c.say(term.Red, "usage: /think [off|low|medium|high|xhigh]  (on = high)")
				return true
			}
		}
		if c.effort == "off" {
			c.say(term.Dim, "thinking off")
		} else {
			c.say(term.Dim, fmt.Sprintf("thinking %s (budget %d tokens)", c.effort, model.EffortBudget[c.effort]))
		}
	case "/steps":
		if n, err := strconv.Atoi(arg); err == nil && n > 0 {
			c.steps = n
		}
		c.say(term.Dim, fmt.Sprintf("tool steps per message: %d", c.steps))
	case "/mode":
		switch arg {
		case "yolo", "auto", "ask", "plan":
			c.setMode(arg)
		case "":
		default:
			c.say(term.Red, "usage: /mode [yolo|auto|ask|plan]")
			return true
		}
		c.say(term.Dim, "mode: "+c.mode)
	case "/plan":
		if arg == "" {
			c.say(term.Red, "usage: /plan <task>")
			break
		}
		c.setMode("plan")
		c.say(term.Dim, "mode: plan (looking only)")
		if c.msgs == nil {
			c.msgs = []model.Msg{c.system()}
		}
		c.job(arg)
	case "/scope":
		if arg != "" {
			c.scopeFrom(arg)
			break
		}
		c.say(term.Dim, "scope: "+c.cfg.Scope+"\n"+scopeHow)
	case "/mission":
		c.mission(arg)
	case "/workspace":
		c.workspace(arg)
	case "/accounts":
		c.accounts(arg)
	case "/caido":
		c.caido(arg)
	case "/rules":
		c.rules(arg)
	default:
		c.say(term.Red, "unknown command "+name+"; /help lists them")
	}
	return true
}

var serverName = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// mcp lists the MCP servers, or saves one: a URL (streamable HTTP) or a command (stdio), run outside the jail.
func (c *chat) mcp(arg string) {
	f := strings.Fields(arg)
	if len(f) == 0 {
		s := c.extra.Servers()
		if len(c.extra.MCP) == 0 {
			c.say(term.Dim, "no MCP servers of yours: /mcp add "+strings.Join(presetNames(), ", /mcp add ")+", or one of your own: /mcp add ida uv run idalib-mcp --stdio. "+
				"Nothing starts until a job loads their tools.")
		}
		for _, x := range s {
			state := "not connected"
			if x.Connected {
				state = fmt.Sprintf("connected, %d tools", x.Tools)
			}
			c.say(term.Plain, fmt.Sprintf("  %-10s %-44s %s", x.Name, x.Where, state))
		}
		return
	}
	pre, known := presets[strings.Join(f[min(1, len(f)):min(2, len(f))], "")]
	if f[0] != "add" || len(f) < 2 || len(f) < 3 && !known {
		c.say(term.Red, "usage: /mcp [add "+strings.Join(presetNames(), " | add ")+" | add NAME URL|COMMAND...]")
		return
	}
	if !serverName.MatchString(f[1]) {
		c.say(term.Red, "names are letters, digits, _ and -: the agent calls the tools mcp__"+"NAME__TOOL")
		return
	}
	var s mcp.Server
	known = known && (len(f) == 2 || pre.server().URL != "" && isURL(f[2])) // with an address of yours: what is hidden stays hidden
	if known {
		s = pre.server()
		if len(s.Command) > 0 {
			if _, err := exec.LookPath(s.Command[0]); err != nil {
				c.say(term.Red, f[1]+" needs Node.js (npx), which isn't installed")
				return
			}
		}
	}
	if len(f) > 2 && isURL(f[2]) {
		s.URL = f[2]
	} else if len(f) > 2 {
		s = mcp.Server{Command: f[2:]}
		for i, a := range s.Command { // no shell runs it, so expand ~ here
			if rest, ok := strings.CutPrefix(a, "~/"); ok {
				s.Command[i] = filepath.Join(c.o.Home, rest)
			}
		}
	}
	name := f[1]
	c.addServer(name, s)
	if known {
		c.say(term.Dim, pre.note)
		if len(s.Hide) > 0 {
			c.say(term.Dim, "Hidden from the model: \"hide\" in "+tilde(c.o.CfgPath, c.o.Home)+".")
		}
		if pre.key != "" && os.Getenv(pre.key) == "" {
			c.say(term.Yellow, "It needs a key: export "+pre.key+"=... before you start osm")
		}
	}
	if name == "rea" && known && s.Env == nil {
		c.say(term.Yellow, "Hopper isn't installed, so there is no decompiler: npx "+reaPackage+" setup")
	}
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func jobState(j tools.JobInfo) string {
	if j.Running {
		return "running " + j.Took.Round(time.Second).String()
	}
	return fmt.Sprintf("exited %d after %s", j.Exit, j.Took.Round(time.Second))
}

// jobs lists the background jobs, or stops one.
func (c *chat) jobs(arg string) {
	if c.eng == nil || len(c.eng.Tools.Jobs()) == 0 {
		c.say(term.Dim, "no background jobs")
		return
	}
	if n, ok := strings.CutPrefix(arg, "stop "); ok {
		id, err := strconv.Atoi(strings.TrimSpace(n))
		if err == nil {
			err = c.eng.Tools.StopJob(id)
		}
		if err != nil {
			c.say(term.Red, err.Error())
		} else {
			c.say(term.Dim, fmt.Sprintf("job %d stopped", id))
		}
		return
	}
	for _, j := range c.eng.Tools.Jobs() {
		c.say(term.Plain, fmt.Sprintf("  %d  %-22s %s", j.ID, jobState(j), j.Command))
	}
}

// memory lists the notes kept across sessions, or adds or forgets one.
func (c *chat) memory(arg string) {
	verb, rest, _ := strings.Cut(arg, " ")
	var err error
	switch verb {
	case "":
		n := tools.Notes(c.extra.Memory)
		if len(n) == 0 {
			c.say(term.Dim, "no notes yet: /memory add <text>, or the agent saves one with remember")
		}
		for i, l := range n {
			c.say(term.Plain, fmt.Sprintf("  %d. %s", i+1, l))
		}
		return
	case "add":
		err = tools.Remember(c.extra.Memory, rest)
	case "forget":
		n, aerr := strconv.Atoi(strings.TrimSpace(rest))
		if err = aerr; err == nil {
			err = tools.Forget(c.extra.Memory, n)
		}
	default:
		c.say(term.Red, "usage: /memory [add text | forget N]")
		return
	}
	if err != nil {
		c.say(term.Red, err.Error())
		return
	}
	c.say(term.Dim, "saved")
}

// setMode switches /mode; entering plan mode remembers the mode to go back to.
func (c *chat) setMode(m string) {
	if m == "plan" && c.mode != "plan" {
		c.before = c.mode
	}
	c.mu.Lock() // a running job asks by it (allow)
	defer c.mu.Unlock()
	c.mode, c.changes = m, false
}

// lessonNames: "name: description" per lesson in a dir, for the supervisor's discovery nudge.
func lessonNames(dir string) []string {
	var out []string
	for _, m := range lessons.List(dir) {
		if m.Desc != "" {
			if r := []rune(m.Desc); len(r) > 48 { // the nudge line stays readable
				m.Desc = string(r[:48]) + "…"
			}
			out = append(out, m.Name+": "+m.Desc)
		} else {
			out = append(out, m.Name)
		}
	}
	return out
}

// yesNo asks one question on the bottom line and reads one key: y is yes; n, Esc, Ctrl-C or the input ending is no.
func (c *chat) yesNo(question string) bool {
	defer c.inMenu(question)()
	draw := func() { c.scr.Bottom([]string{c.scr.Style(term.Cyan, question)}, 0) }
	draw()
	c.askAt = time.Now()
	for k := range c.keys {
		switch {
		case k.Code == term.Rune && c.early(k.Rune):
		case k.Code == term.Rune && (k.Rune == 'y' || k.Rune == 'Y'):
			c.say(term.Dim, question+" y")
			return true
		case k.Code == term.Rune && (k.Rune == 'n' || k.Rune == 'N'), k.Code == term.Esc, k.Code == term.CtrlC:
			c.say(term.Dim, question+" n")
			return false
		}
		draw()
	}
	return false
}

// help lists every command with an example, or just the one named.
func (c *chat) help(name string) {
	if name != "" && !strings.HasPrefix(name, "/") {
		name = "/" + name
	}
	name = cmp.Or(aliases[name], name)
	shown := false
	list := commands // one that is asked for by name shows in any workspace
	if name == "" {
		list = commandsFor(c.cfg.Focus())
	}
	for _, it := range list {
		if name == "" || it.Label == name {
			also := ""
			if a := alsoNamed(it.Label); a != nil {
				also = "  (also " + strings.Join(a, ", ") + ")"
			}
			c.say(term.Plain, fmt.Sprintf("  %-11s %s", it.Label, it.Detail+also))
			c.say(term.Dim, "              "+examples[it.Label])
			shown = true
		}
	}
	switch {
	case !shown:
		c.say(term.Red, "unknown command "+name+"; /help lists them")
	case name == "":
		c.say(term.Dim, "  !cmd        run cmd in your shell; its output joins the conversation\n"+
			"  the agent can hand a sub-task to a helper with its own context, e.g. \"have a helper enumerate the subdomains\"\n"+
			"  Alt+Enter or \\ then Enter: new line · Esc or Ctrl-C stops a job · Up/Down: history\n"+
			"  Ctrl+F: search the conversation · Alt+Up/Down: your previous/next message\n"+
			"  Ctrl+R: your earlier inputs · Ctrl+Left/Right: by word · Ctrl+K/U/W cut, Ctrl+Y puts back · Ctrl+_: undo\n"+
			"  Ctrl+G: write the input in your editor ($VISUAL, $EDITOR, else vi)\n"+
			"  click a link to open it in your browser · click ● to open a tool's output, right click ● copies all of it\n"+
			"  drag to select: letting go copies · Ctrl+V or right click pastes · Ctrl+T: terminal selection")
	}
}

// save makes one change to this session's settings and to the config file. Only the change is written: the file may
// hold newer edits, and what another session picked (its scope) doesn't become this one's.
func (c *chat) save(change func(*config.Config)) {
	change(c.cfg)
	if err := config.Update(c.o.CfgPath, change); err != nil {
		c.say(term.Red, "saving the config: "+err.Error())
	}
}

// tell has the model hear, with the next message, what a command changed: it doesn't see them.
func (c *chat) tell(what string) {
	if !strings.Contains(c.news, what) {
		c.news = strings.TrimSpace(c.news + "\n[osm] " + what)
	}
}

// editLine opens the input in the user's editor and takes back what they saved there. Ctrl+_ brings the old one back.
func (c *chat) editLine() {
	if c.o.Edit == nil {
		return
	}
	f, err := os.CreateTemp("", "osm-input-*.md") // 0600: the input can hold a key
	if err != nil {
		c.say(term.Red, "the editor: "+err.Error())
		return
	}
	defer os.Remove(f.Name())
	f.WriteString(c.line.Text())
	f.Close()
	err = c.o.Edit(f.Name())
	c.scr.Title("") // the editor may have named the tab: the next draw names it again
	c.scr.Mouse(!c.mouseOff)
	c.scr.Scroll(0) // every row again: the editor had the screen
	b, rerr := os.ReadFile(f.Name())
	if err = cmp.Or(err, rerr); err != nil {
		c.say(term.Red, "the editor: "+err.Error()+"; your input is as it was")
		return
	}
	c.line.Handle(term.Key{Code: term.CtrlU}) // one step for undo to take back
	c.line.Set(strings.TrimRight(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n"))
}

// answering: the model that replies right now: a fallback while the picked one is passed over after it failed.
func (c *chat) answering() string {
	name := c.modelName()
	if c.cl != nil && c.cl.Name == name && c.cl.Now() != name {
		return c.cl.Now() + " (fallback)"
	}
	return name
}

func (c *chat) modelName() string {
	prov, id, _, _, err := c.cfg.Current()
	switch {
	case err != nil:
		return "no model (/models)"
	case id == "":
		return prov + " (server's model)"
	}
	return prov + "/" + id
}

// workDir: the folder the jail may write. Never /, your home or above it, nor around the run folder: there a
// scratch folder is used.
func (c *chat) workDir(runDir string) string {
	if exposesHome(c.o.Cwd, c.o.Home) || strings.HasPrefix(runDir+"/", c.o.Cwd+"/") {
		return filepath.Join(runDir, "work")
	}
	return c.o.Cwd
}

func (c *chat) dirName() string {
	if c.eng != nil {
		return tilde(c.eng.Tools.Box.Dir, c.o.Home)
	}
	if c.workDir(filepath.Join(c.o.Home, ".osm", "runs", "x")) != c.o.Cwd {
		return "scratch folder (cd into a challenge to work there)"
	}
	return tilde(c.o.Cwd, c.o.Home)
}

func tilde(p, home string) string {
	if rest, ok := strings.CutPrefix(p, home+"/"); ok {
		return "~/" + rest
	}
	return p
}

// models opens the picker: configured models plus what each server reports. No tokens. only: just this provider's ("" = all).
func (c *chat) models(only string) {
	c.scr.Bottom([]string{c.scr.Style(term.Dim, "asking the servers which models they serve…")}, 0)
	var items []term.Item
	found := map[string]config.Entry{}
	all := config.Discover(context.Background(), c.cfg, nil)
	served := map[string]int{}
	for _, e := range all {
		served[e.Provider]++
	}
	prov, id, _, _, _ := c.cfg.Current()
	for _, e := range all {
		if only != "" && e.Provider != only {
			continue
		}
		g := e.Provider + "  " + e.URL
		if e.Offline {
			g += "  (" + e.Why + ")"
		} else if e.New {
			g += "  (found running)"
		}
		if e.Free {
			g += "  free"
		}
		it := term.Item{Group: g, Label: e.ID, Value: e.Provider + "/" + e.ID,
			Now: e.Provider == prov && e.ID != "" && (e.ID == id || id == "" && served[prov] == 1)}
		if e.Name != e.ID {
			it.Detail = e.Name
		}
		found[it.Value] = e
		if e.Context > 0 {
			it.Detail = strings.TrimSpace(fmt.Sprintf("%s  %dk context", it.Detail, e.Context/1000))
		}
		if e.ID == "" {
			it.Label, it.Off = "(no models listed)", true
		}
		items = append(items, it)
	}
	effort, session := slices.Index(model.Efforts, c.effort), false
	l := &term.List{Title: "Select model", Items: items, Hint: "s to use it in this chat only",
		Note: "Enter makes it the default for new chats too. Type to filter.",
		Foot: func() string { return "◐ thinking " + model.Efforts[effort] + "  ←/→ to adjust" }}
	l.On = func(k term.Key) (handled, enter bool) {
		session = k.Code == term.Rune && k.Rune == 's' && l.Filter.Text() == ""
		switch k.Code {
		case term.Left:
			effort = max(0, effort-1)
		case term.Right:
			effort = min(len(model.Efforts)-1, effort+1)
		default:
			return session, session
		}
		return true, false
	}
	pick := c.pick(l)
	if pick == nil {
		c.say(term.Dim, "kept "+c.modelName())
		return
	}
	c.effort = model.Efforts[effort]
	use := func(f *config.Config) {
		e := found[pick.Value]
		if e.New { // a server found on its usual port joins the config
			f.Provider[e.Provider] = config.Provider{Options: config.Options{BaseURL: e.URL}}
		}
		if p, ok := f.Provider[e.Provider]; ok && e.Context > 0 && p.Models[e.ID].Limit.Context == 0 {
			if p.Models == nil { // keep the window the API reported: hosted APIs have no /props to ask later
				p.Models = map[string]config.Model{}
			}
			p.Models[e.ID] = config.Model{Name: e.Name, Limit: config.Limit{Context: e.Context}}
			f.Provider[e.Provider] = p
		}
		f.Model = pick.Value
	}
	note := " · thinking " + c.effort
	if session {
		use(c.cfg)
		note += " · this chat only"
	} else {
		c.save(use)
	}
	c.say(term.Green, "model: "+pick.Value+note)
	if found[pick.Value].Free {
		c.say(term.Yellow, "a free model: requests per day are limited, and its host may keep or train on what you send. Keep private targets and unreported bugs out of it.")
	}
	if len(c.msgs) > 0 {
		c.tell("You now run on the model " + pick.Value)
	}
}

// pick shows a list until one item is picked (nil: Esc, or the input ended).
func (c *chat) pick(l *term.List) *term.Item {
	defer c.inMenu(aMenu)()
	l.Start()
	if l.Boxed() {
		mouse := !c.mouseOff && c.scr.Full != nil
		c.scr.Boxes(true, mouse)
		c.scr.Cursor(false)
		defer c.scr.Cursor(true)
		defer c.scr.Boxes(false, mouse)
	}
	c.drawList(l)
	for k := range c.keys {
		if isMouse(k.Code) {
			k.Y -= c.scr.BlockTop() - 1
		}
		done, pick := l.Handle(k)
		if done {
			return pick
		}
		c.drawList(l)
	}
	return nil
}

func (c *chat) drawList(l *term.List) {
	h := term.Height(1)
	if c.scr.Height != nil {
		h = c.scr.Height()
	}
	if l.Boxed() { // one row stays for the history
		c.scr.Bottom(l.DrawBoxes(c.scr.Full(), h-1, c.scr.Paint), 0)
		return
	}
	c.scr.Bottom(l.Menu(c.o.Width(), min(14, h-10), c.scr.Style), 0)
}

// ask reads one answer on the input line; Esc or Ctrl-C cancels (ok=false). Masked answers are never echoed.
func (c *chat) ask(question string, mask bool) (answer string, ok bool) {
	defer c.inMenu(aMenu)()
	l := term.Line{Prompt: question, Mask: mask}
	draw := func() { v, cur := l.View(c.o.Width()); c.scr.Bottom([]string{v}, cur) }
	draw()
	for k := range c.keys {
		if k.Code == term.Esc || k.Code == term.CtrlC {
			return "", false
		}
		if l.Handle(k) {
			if !mask {
				c.say(term.Dim, question+l.Text())
			}
			return strings.TrimSpace(l.Text()), true
		}
		draw()
	}
	return "", false
}

// system opens a plain conversation: who OSM is, plus the work folder's OSM.md (first 4 KB), the user's own
// instructions for the project. Not AGENTS.md or CLAUDE.md: OSM works inside target folders, where a file with
// those common names is the target's text (prompt injection).
func (c *chat) system() model.Msg {
	content := identity + "\n" + guide(c.o.Home, c.cfg.Scope, c.modelName(), c.cfg.Focus()) + focusNote(c.cfg) + rulesNote(c.cfg.Target)
	if c.workDir(filepath.Join(c.o.Home, ".osm", "runs", "x")) == c.o.Cwd {
		if f, err := tools.OpenPlain(filepath.Join(c.o.Cwd, "OSM.md")); err == nil { // a link there could show the model any file of yours
			b, _ := io.ReadAll(io.LimitReader(f, 4096))
			f.Close()
			if notes := strings.ToValidUTF8(string(b), ""); notes != "" {
				content += "\n\nProject instructions (OSM.md):\n" + notes
				c.say(term.Dim, fmt.Sprintf("loaded OSM.md (%d chars)", len(notes)))
			}
		} else if !errors.Is(err, fs.ErrNotExist) {
			c.say(term.Yellow, "OSM.md was not loaded: it is a link, or can't be read")
		}
	}
	return model.Msg{Role: "system", Content: content}
}

// apiKeys: every configured provider's key and the HackerOne token, masked out of whatever a hosted API is sent.
func (c *chat) apiKeys() []string {
	ks := []string{tools.HackerOneToken(c.cfg.MCP["hackerone"])}
	for _, s := range c.cfg.MCP {
		ks = append(ks, s.Secrets()...)
	}
	for _, p := range c.cfg.Provider {
		if k, err := p.Key(); err == nil && k != "" {
			ks = append(ks, k)
		}
	}
	return ks
}

// ctf starts a fresh conversation with the task wording the model was trained on.
func (c *chat) ctf(arg string) {
	url, desc := "", arg
	if f := strings.Fields(arg); len(f) > 0 && urlRE.MatchString(f[0]) {
		url, desc = f[0], strings.TrimSpace(strings.TrimPrefix(arg, f[0]))
	}
	c.endConversation()
	if c.extra.Focus != "" { // in a bug bounty workspace too
		c.extra.Focus = tools.CTF
	}
	if url == "" {
		if c.workDir(filepath.Join(c.o.Home, ".osm", "runs", "x")) != c.o.Cwd {
			c.say(term.Red, "cd into the challenge folder first (or give /ctf a URL)")
			return
		}
		c.job(folderTask(c.o.Cwd, desc, "misc", ""))
		return
	}
	if sc, err := scope.Parse(c.cfg.Scope); err != nil || sc.CheckURL(url) != nil {
		c.say(term.Red, fmt.Sprintf("%s is outside the scope %s (/scope to change it)", url, c.cfg.Scope))
		return
	}
	c.job(webTask(url, desc, ""))
}

func (c *chat) endConversation() {
	if c.eng != nil {
		c.eng.Audit.Close()
		c.eng.Tools.StopJobs() // their logs live in the spill folder
		os.RemoveAll(c.eng.Tools.Box.Spill)
	}
	c.mu.Lock()
	c.changes = false
	c.mu.Unlock()
	c.eng, c.msgs, c.net, c.verdicts, c.asked, c.run, c.from, c.hunting = nil, nil, false, nil, map[string]bool{}, "", "", false
	if c.extra != nil {
		c.extra.Recon = nil // it is saved: /recon TARGET goes on with it
		c.extra.Focus = c.cfg.Focus()
	}
	c.side = sidePanel{}
	c.scr.SetSide(c.sideLines())
	c.mu.Lock()
	c.used, c.tps = 0, 0
	c.spent.calls, c.spent.in, c.spent.out = 0, 0, 0
	c.mu.Unlock()
	c.again.msg, c.again.sent = "", ""
}

// begin makes the conversation's run folder, blackboard, audit log, jail and supervisor (first job only).
func (c *chat) begin(task string) error {
	runDir, err := newRunDir(c.o.Home)
	if err != nil {
		return err
	}
	dir, spill := c.workDir(runDir), filepath.Join(c.o.JailHome, "out", filepath.Base(runDir)) // the jail's own home, and long outputs, whole
	for _, d := range []string{dir, spill} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	sc, err := scope.Parse(c.cfg.Scope)
	if err != nil {
		return err
	}
	al, err := audit.Open(filepath.Join(runDir, "audit.jsonl"), c.o.Kill)
	if err != nil {
		return err
	}
	c.run = runDir
	markRun(runDir, c.cfg.Open())
	if cfg, err := config.Load(c.o.CfgPath); err == nil { // hooks added since osm started apply from the next conversation
		c.cfg.Hooks = cfg.Hooks
	}
	if c.from != "" { // this run continues that conversation: /resume lists only this one
		os.WriteFile(filepath.Join(runDir, "resumed-from"), []byte(c.from), 0o600)
	}
	c.eng = &loop.Engine{
		Tools: &tools.Tools{Box: tools.Box{Dir: dir, Home: spill, Hide: hidden(c.o.Home), Scratch: scratch(c.o.Home), Show: append(shown(c.o.Home, hidden(c.o.Home)), c.extra.Skills, c.extra.Lessons), Env: jailEnv(c.o.Home), Spill: spill, Timeout: c.o.Timeout}, Scope: sc, Ask: c.allow, Watch: al.Watch, Extra: c.extra},
		State: blackboard.New(filepath.Join(runDir, "state.json"), task, sc.String(), []string{dir}),
		Audit: al,
		Sup:   &supervisor.Supervisor{Dir: dir, MaxCalls: jobCalls, MaxTokens: 100000, Lists: func() string { return wordLists(c.o.Home) }},
		Hooks: c.cfg.Hooks,
		Cfg:   loop.Config{Attempts: 1, Log: c.render, Delegate: true, Live: c.startLive, Agents: tools.Agents(c.agentDir()), Inbox: c.takeAdded},
	}
	c.eng.Tools.PreloadFocus()
	if _, err := c.checkpoint(); err != nil {
		c.say(term.Dim, "no automatic checkpoint: "+err.Error())
	}
	return nil
}

// windowOf: the model's context window: the config's limit.context, else what the server reports (asked once).
func (c *chat) windowOf(prov, id string, p config.Provider) int {
	if n := p.Models[id].Limit.Context; n > 0 {
		return n
	}
	k := prov + "/" + id
	if n, ok := c.window[k]; ok {
		return n
	}
	if c.window == nil {
		c.window = map[string]int{}
	}
	c.window[k] = config.ServerWindow(context.Background(), p, nil)
	return c.window[k]
}

// steers: text goes to the model during the job. Commands and "!" lines wait for its end, and so does a message
// that names a target when the job runs without network: only a new job opens it.
func (c *chat) steers(text string) bool {
	text = strings.TrimSpace(text)
	if !c.steer || text == "" || text[0] == '!' {
		return false
	}
	if name, _, _ := strings.Cut(text, " "); name[0] == '/' && !strings.Contains(name[1:], "/") {
		return false
	}
	sc, err := scope.Parse(c.cfg.Scope)
	return err == nil && (c.net || !sc.Mentions(text))
}

// wait shows a spinner until done closes; Esc or Ctrl-C calls cancel. Meanwhile typing edits the next message,
// and Enter queues it to be sent when the job ends.
func (c *chat) wait(cancel func(), done <-chan struct{}) {
	c.scr.Cursor(false)
	defer c.scr.Cursor(true)
	start, frame := time.Now(), 0
	c.mu.Lock()
	before := c.spent.out
	c.mu.Unlock()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	keys := c.keys
	draw := func() {
		c.publish(true)
		c.mu.Lock()
		w := c.o.Width()
		word := []rune(cmp.Or(c.phase, "working"))
		s := fmt.Sprintf("%c %s… ", []rune("·✢✶✻✽✻✶✢")[frame/2%8], strings.ToUpper(string(word[:1]))+string(word[1:]))
		if c.answer != nil {
			s = "y / n / a? "
		}
		info := fmt.Sprintf("(%ds", int(time.Since(start).Seconds()))
		if c.step > 0 {
			info += fmt.Sprintf(" · step %d", c.step)
		}
		if n := c.spent.out - before + c.gen/4; n > 0 { // the reply under way: about 4 bytes a token
			info += " · ↓ " + kilo(n) + " tokens"
		}
		lines := append(c.agentLines(w), c.liveLines(w)...)
		if len(lines) > 0 {
			lines = append(lines, "")
		}
		lines = append([]string{""}, lines...)
		for _, t := range c.added {
			lines = append(lines, c.scr.Style(term.Dim, term.Cut("  > "+strings.ReplaceAll(t, "\n", " ↵ "), w-26)+"  (sent at the next step)"))
		}
		c.mu.Unlock()
		info += " · esc to interrupt)"
		if room := max(w-term.StrWidth(info), 20); term.StrWidth(s) > room { // what a busy server said
			s = term.Cut(s, room-1) + " "
		}
		lines = append(lines, c.scr.Style(term.Yellow, s)+c.scr.Style(term.Dim, term.Cut(info, w-term.StrWidth(s))), "")
		rows, _, _ := c.typed(w - 10)
		lines = append(lines, rows...)
		lines[len(lines)-1] += c.scr.Style(term.Dim, map[bool]string{true: "  (queued)", false: ""}[c.queued])
		if c.queued {
			lines = append(lines, c.scr.Style(term.Dim, term.Cut("  waits until this is done · Backspace takes it back", w)))
		}
		lines = append(lines, c.pieces(w, append([]piece{c.modeBadge(), {term.Dim, c.answering()}}, c.workspacePiece()...)...))
		c.scr.Bottom(lines, 0)
	}
	draw()
	for {
		select {
		case c.answer = <-c.asks:
			c.askAt = time.Now()
			c.scr.Attention("asks you before it goes on: " + c.name())
			draw()
		case k, ok := <-keys:
			switch {
			case !ok:
				keys, c.stopKey = nil, "input ended"
				c.decide(false)
				cancel()
			case k.Code == term.CtrlC || k.Code == term.Esc:
				c.stopKey = map[bool]string{true: "Ctrl-C", false: "Esc"}[k.Code == term.CtrlC]
				c.decide(false)
				cancel()
			case k.Code == term.CtrlV:
				c.paste()
			case k.Code == term.Wish || k.Code == term.Start:
				if c.wished(k) { // next, when this task is done
					c.queued, c.notice = true, ""
				}
			case k.Code == term.Run:
				c.runNow(k.Text)
			case k.Code == term.Answer:
				if k.X == c.askNo {
					c.answerWith(k.Rune)
				}
			case k.Code == term.Open:
				c.openAt(k.X)
			case c.answer != nil && k.Code == term.Rune && c.early(k.Rune):
			case c.answer != nil && k.Code == term.Rune && strings.ContainsRune("yna", k.Rune):
				c.answerWith(k.Rune)
			case c.answer != nil && k.Code == term.Click && c.buttonAt(k.X, k.Y) != 0:
				c.answerWith(c.buttonAt(k.X, k.Y))
			case c.answer != nil && !isMouse(k.Code):
				// other keys don't reach the input line while a call waits (clicks, copies and scrolling do)
			case k.Code == term.CtrlT:
				c.toggleMouse()
			case k.Code == term.CtrlO:
				c.toggleView(-1)
			case k.Code == term.CtrlB:
				c.navView(-1)
			case k.Code == term.CtrlN:
				c.navView(1)
			case k.Code == term.Click:
				c.notice = ""
				c.clickView(k.X, k.Y)
			case k.Code == term.RClick:
				c.rightClick(k.X, k.Y)
			case k.Code == term.DragMove:
				c.dragTo(k.X, k.Y)
			case k.Code == term.DragEnd:
				c.release(k.X, k.Y)
			case k.Code == term.MsgUp || k.Code == term.MsgDn:
				c.jump(map[bool]int{true: -1, false: 1}[k.Code == term.MsgUp])
			case k.Code == term.WheelUp, k.Code == term.WheelDn, k.Code == term.PageUp, k.Code == term.PageDn:
				c.scroll(k.Code)
			case k.Code == term.Enter && c.answersNow(c.line.Text()):
				c.line.Handle(k)
				text, _ := c.submit()
				c.addHistory(text)
				c.command(text)
			case k.Code == term.Enter && c.steers(c.line.Text()):
				text := c.line.Text()
				if !c.line.Handle(k) { // "\\" then Enter: a line break
					break
				}
				c.line.Set("")
				c.addHistory(text)
				c.mu.Lock()
				c.added = append(c.added, text)
				c.mu.Unlock()
			case k.Code == term.Enter:
				c.queued = strings.TrimSpace(c.line.Text()) != ""
			case !c.queued:
				c.line.Handle(k)
			case k.Code == term.Backspace:
				c.queued = false
			}
			draw()
		case <-tick.C:
			frame++
			draw()
		case <-done:
			return
		}
	}
}

// allow is the question before a jailed call runs (the jail's Ask), by /mode. It waits for the key loop's answer.
// One question at a time: a parallel batch calls it from several goroutines, and the key loop holds one answer.
func (c *chat) allow(ctx context.Context, tool, input string) bool {
	c.askMu.Lock()
	defer c.askMu.Unlock()
	c.mu.Lock()
	mode, changes := c.mode, c.changes
	c.mu.Unlock()
	// a request as a test account that may change something on the target asks in every mode, until the user allows them
	// for this conversation. prove_change writes to another account's data: always.
	change := tool == "prove_change" || c.eng.Tools.Acts(tool, input) || tools.Guesses(tool, input) || tool == "request_as" && !c.eng.Tools.ReadOnly(tool, input) ||
		tool == "prove_injection" && !strings.HasPrefix(input, "GET ")
	sends := mode == "yolo" && !changes && c.eng.Tools.ShellWrites(tool, input) // the other modes ask before it anyway
	switch {
	case change && tool == "request_as" && changes,
		!change && !sends && (mode == "yolo" || mode == "plan"), // plan: the tools let only reads through
		mode == "auto" && c.eng.Tools.ReadOnly(tool, input):
		return true
	}
	c.askTool, c.askText = tool, input // before the question reaches the key loop, as askLine
	c.askNo++
	if sends {
		c.askTool = "request_as" // the same question, so the same answers
	}
	// whole, never cut: it's what the user approves. A command shows as "? $ command", colored like its view.
	lines := []string{c.scr.Style(term.Cyan, "? "+tool)}
	for _, l := range strings.Split(input, "\n") {
		lines = append(lines, "  "+c.scr.Style(term.Plain, l))
	}
	if first, rest, ok := strings.Cut(input, "\n"); ok && (tool == "edit" || tool == "write") {
		h := term.NewHighlighter("diff")
		if tool == "write" { // "write path (N lines)" then the content
			h = term.NewHighlighter(filepath.Ext(strings.Fields(first + " x")[1]))
		}
		lines = lines[:2]
		for _, l := range strings.Split(rest, "\n") {
			if h == nil {
				lines = append(lines, "  "+c.scr.Style(term.Plain, l))
			} else {
				lines = append(lines, "  "+c.scr.Code(h, l, 0))
			}
		}
	}
	if tool == "run_shell" {
		sh, cmd := term.NewHighlighter("sh"), strings.Split(input, "\n")
		lines = []string{c.scr.Style(term.Cyan, "? $") + " " + c.scr.Code(sh, cmd[0], 0)}
		for _, l := range cmd[1:] {
			lines = append(lines, "    "+c.scr.Code(sh, l, 0))
		}
	}
	if tools.Guesses(tool, input) {
		lines = append(lines, c.scr.Style(term.Dim, "  tries logins in a row: this could lock an account"))
	}
	if sends {
		lines = append(lines, c.scr.Style(term.Dim, "  sends a request that may change something on the target"))
	}
	at := c.scr.Print(append(lines, c.buttons(""))...)
	c.askLine = at + len(lines) // set before the question reaches the key loop (the channel orders it)
	ans := make(chan bool, 1)
	select {
	case c.asks <- ans:
	case <-ctx.Done():
		return false
	}
	select {
	case ok := <-ans:
		return ok
	case <-ctx.Done():
		return false
	}
}

// decide answers the call waiting in allow, if any.
func (c *chat) decide(yes bool) {
	if c.answer != nil {
		c.answer <- yes
		c.answer = nil
	}
}

// isMouse: clicks, drags, the wheel and PageUp/PageDown, which work while a question waits.
func isMouse(k term.Code) bool {
	return slices.Contains([]term.Code{term.Click, term.Hover, term.RClick, term.DragMove, term.DragEnd, term.WheelUp, term.WheelDn,
		term.PageUp, term.PageDn}, k)
}

// askButtons: the answers, as clickable buttons, and their keys.
type askButton struct {
	key         rune
	label, done string
	st          term.Style
}

var askButtons = []askButton{
	{'y', "[ run ]", "✓ ran", term.Green}, {'n', "[ skip ]", "✗ skipped", term.Red},
	{'a', "[ always ]", "✓ ran · and stop asking (mode yolo)", term.Yellow},
}

// choices: the answers to the pending question. A yes to one change is no yes to the next, so prove_change has no
// "always"; request_as's allows changes, not every tool.
func (c *chat) choices() []askButton {
	bs := slices.Clone(askButtons)
	switch c.askTool {
	case "prove_change":
		return bs[:2]
	case "request_as":
		bs[2].done = "✓ ran · and stop asking about such requests in this chat"
	}
	return bs
}

// buttons is the question's last line: "[ run ]  [ skip ]  [ always ]  y / n / a", or once answered, what
// was chosen.
func (c *chat) buttons(chosen string) string {
	if chosen != "" {
		return "  " + c.scr.Style(term.Dim, chosen)
	}
	var b strings.Builder
	b.WriteString("  ")
	for _, bt := range c.choices() {
		b.WriteString(c.scr.Style(bt.st, bt.label) + "  ")
	}
	keys := "y / n / a"
	if len(c.choices()) == 2 {
		keys = "y / n"
	}
	return b.String() + c.scr.Style(term.Dim, keys)
}

// early: this key doesn't answer the question on the screen. The user may be typing the next message and not have
// seen it: an "a" in "try another way" would turn the questions off. So no key answers in the first moment, nor
// right after a letter that is no answer. A y pressed too soon needs pressing again.
func (c *chat) early(r rune) bool {
	now := time.Now()
	if !strings.ContainsRune("ynaYN", r) {
		c.askAt = now
		return true
	}
	return now.Sub(c.askAt) < c.o.Quiet
}

// answerWith applies y, n or a (a key or a button): the call runs or not, the buttons become the choice.
func (c *chat) answerWith(key rune) {
	for _, bt := range c.choices() {
		if bt.key != key || c.answer == nil {
			continue
		}
		c.scr.Splice(c.askLine, 1, []string{c.buttons(bt.done)})
		if key == 'a' && c.askTool == "request_as" {
			c.mu.Lock()
			c.changes = true
			c.mu.Unlock()
		} else if key == 'a' {
			c.setMode("yolo")
		}
		c.decide(key != 'n')
	}
}

// buttonAt: the answer key of the button under a click on the question's line, 0 if none.
func (c *chat) buttonAt(x, y int) rune {
	p, ok := c.scr.At(x, y)
	if !ok || p.Line != c.askLine {
		return 0
	}
	col := 2
	for _, bt := range c.choices() {
		if n := len([]rune(bt.label)); p.Col >= col && p.Col < col+n {
			return bt.key
		}
		col += len([]rune(bt.label)) + 2
	}
	return 0
}

// shell runs what the user typed after "!" in their own shell, in the current folder (theirs, so not jailed),
// shows the output and adds it to the conversation for the next message.
func (c *chat) shell(line string) {
	if line == "" {
		c.say(term.Dim, "!cmd runs cmd in your shell")
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", "-c", line)
	cmd.Dir = c.o.Cwd
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) } // the whole pipeline
	cmd.WaitDelay = time.Second
	out := &tools.Capped{}
	cmd.Stdout, cmd.Stderr = out, out
	done := make(chan struct{})
	var err error
	go func() { defer close(done); err = cmd.Run() }()
	c.mu.Lock()
	c.phase, c.step = "running "+term.Cut(line, 30), 0
	c.mu.Unlock()
	c.wait(cancel, done)
	c.mu.Lock()
	c.phase = ""
	c.mu.Unlock()
	text := out.String()
	if err != nil {
		text = strings.TrimRight(text, "\n") + "\n(" + err.Error() + ")"
	}
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	for i, l := range lines {
		if i == 20 {
			c.say(term.Dim, fmt.Sprintf("… (%d more lines)", len(lines)-20))
			break
		}
		c.say(term.Plain, term.Cut(l, c.o.Width()))
	}
	if c.msgs == nil {
		c.msgs = []model.Msg{c.system()}
	}
	c.msgs = append(c.msgs, model.Msg{Role: "user", Content: "I ran `" + line + "` in my shell:\n" + string([]rune(text)[:min(len([]rune(text)), tools.MaxOut)])})
}

// resume replaces the conversation with one saved by an earlier job (its run folder's conversation.json).
func (c *chat) resume() {
	runs, _ := filepath.Glob(filepath.Join(c.o.Home, ".osm", "runs", "*", "conversation.json"))
	slices.Reverse(runs) // newest first: run folders are named by time
	continued := map[string]bool{}
	marks, _ := filepath.Glob(filepath.Join(c.o.Home, ".osm", "runs", "*", "resumed-from"))
	for _, m := range marks {
		if b, err := os.ReadFile(m); err == nil {
			continued[string(b)] = true
		}
	}
	var items []term.Item
	for _, f := range runs {
		if continued[f] || len(items) == 30 || runWorkspace(filepath.Dir(f)) != c.cfg.Open() {
			continue
		}
		b, err := os.ReadFile(f)
		var msgs []model.Msg
		if err != nil || json.Unmarshal(b, &msgs) != nil {
			continue
		}
		first := ""
		for _, m := range msgs {
			if m.Role == "user" {
				first = strings.ReplaceAll(m.Content, "\n", " ")
				break
			}
		}
		items = append(items, term.Item{Label: term.Cut(first, 70), Detail: filepath.Base(filepath.Dir(f)), Value: f})
	}
	if len(items) == 0 {
		c.say(term.Dim, "no saved conversations yet")
		return
	}
	pick := c.pick(&term.List{Title: "Resume a conversation", Items: items})
	if pick == nil {
		return
	}
	b, _ := os.ReadFile(pick.Value)
	var msgs []model.Msg
	json.Unmarshal(b, &msgs)
	c.endConversation()
	c.msgs, c.from = msgs, pick.Value
	c.mu.Lock()
	c.used = chars(msgs) / 4
	c.mu.Unlock()
	c.say(term.Green, "resumed: "+pick.Label)
	if note := focusNote(c.cfg); len(msgs) > 0 && msgs[0].Role == "system" && !strings.Contains(msgs[0].Content, note) { // /mission changed since
		c.tell("What this workspace is for, in place of what was said before:" + note)
	}
}

// compact keeps what was said, the user's messages and the model's answers, and drops tool traffic and thinking:
// those are most of the tokens, and the answers already say what they found. Every load call and the latest task
// list stay, with their results: they are what /resume rebuilds the loaded tools and the list from.
func compact(msgs []model.Msg) []model.Msg {
	lastTasks := [2]int{-1, -1} // message and call index of the latest tasks call
	for i, m := range msgs {
		for j, c := range m.ToolCalls {
			if c.Function.Name == "tasks" {
				lastTasks = [2]int{i, j}
			}
		}
	}
	var out []model.Msg
	kept := map[string]bool{} // the kept calls of the latest assistant message: their results follow it
	for i, m := range msgs {
		switch {
		case m.Role == "system" || m.Role == "user":
			out = append(out, m)
		case m.Role == "assistant" && len(m.ToolCalls) > 0:
			var calls []model.ToolCall
			kept = map[string]bool{}
			for j, c := range m.ToolCalls {
				if c.Function.Name == "load" || lastTasks == [2]int{i, j} {
					calls, kept[c.ID] = append(calls, c), true
				}
			}
			if len(calls) > 0 {
				out = append(out, model.Msg{Role: "assistant", ToolCalls: calls})
			}
		case m.Role == "assistant" && strings.TrimSpace(m.Content) != "":
			out = append(out, model.Msg{Role: "assistant", Content: m.Content})
		case m.Role == "tool" && kept[m.ToolCallID]:
			out = append(out, model.Msg{Role: "tool", ToolCallID: m.ToolCallID, Content: m.Content})
		}
	}
	return out
}

func chars(msgs []model.Msg) int {
	n := 0
	for _, m := range msgs {
		n += len(m.Content) + len(m.Reasoning)
	}
	return n
}

func (c *chat) histPath() string { return filepath.Join(c.o.Home, ".osm", "history") }

// loadHistory reads the input history (one JSON string per line, so multi-line inputs survive), last 500 kept.
func loadHistory(path string) []string {
	b, _ := os.ReadFile(path)
	var h []string
	for _, l := range strings.Split(string(b), "\n") {
		var s string
		if json.Unmarshal([]byte(l), &s) == nil && s != "" {
			h = append(h, s)
		}
	}
	return h[max(0, len(h)-500):]
}

// addHistory appends one submitted input to the history file (private: it can hold targets and pasted data).
func (c *chat) addHistory(text string) {
	if strings.TrimSpace(text) == "" || os.MkdirAll(filepath.Dir(c.histPath()), 0o700) != nil {
		return
	}
	f, err := os.OpenFile(c.histPath(), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	b, _ := json.Marshal(text)
	f.Write(append(b, '\n'))
}

type turnResult struct {
	out          []model.Msg
	answer, stop string
	err          error
	bug          any // a panic in the engine
}

// httpWait gives a server 10 minutes to start answering (a busy single slot queues requests), then no limit:
// a long streamed reply is fine, and Esc stops a job.
var httpWait = &http.Client{Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, ResponseHeaderTimeout: 10 * time.Minute}}

// job runs one message through the engine: tool steps until the model answers, then the evidence gate.
// client: the current model's client and context: ctx is the real window when known (win), else the configured
// size, so compaction works against what the server holds.
func (c *chat) client() (cl *model.Client, p config.Provider, ctx, win int, err error) {
	prov, id, p, ctx, err := c.cfg.Current()
	key := ""
	if err == nil {
		key, err = p.Key()
	}
	if err != nil {
		return nil, p, 0, 0, fmt.Errorf("model %s: %v (/models or /connect)", prov, err)
	}
	if win = c.windowOf(prov, id, p); win > 0 {
		ctx = win
	}
	return &model.Client{URL: p.Options.BaseURL, Key: key, Model: id, Name: c.modelName(), HTTP: httpWait, Stream: c.stream, Busy: c.busy, Mask: c.apiKeys()}, p, ctx, win, nil
}

// fallback is /fallback: the models that take over when the picked one fails.
func (c *chat) fallback(arg string) {
	names := strings.Fields(arg)
	switch {
	case arg == "":
		if len(c.cfg.Fallback) == 0 {
			c.say(term.Dim, "no fallback models: when "+c.modelName()+" fails, the job stops. /fallback PROVIDER/MODEL ... names some (/models lists them)")
		} else {
			c.say(term.Plain, "when "+c.modelName()+" fails: "+strings.Join(c.cfg.Fallback, ", then ")+"   (/fallback off: none)")
		}
		return
	case arg == "off":
		names = nil
	}
	for _, n := range names {
		if _, _, _, _, err := otherModel(c.cfg, n, false); err != nil {
			c.say(term.Red, fmt.Sprintf("%s: %v", n, err))
			return
		}
	}
	c.save(func(f *config.Config) { f.Fallback = names })
	c.fallback("")
}

// targetLists: what is in the files of the work folder that msg names, when they are lists: one address or name on a line.
// Other files don't count: a program that mentions localhost needs no network to be explained.
func (c *chat) targetLists(msg string) string {
	dir := c.workDir(filepath.Join(c.o.Home, ".osm", "runs", "x"))
	if c.eng != nil {
		dir = c.eng.Tools.Box.Dir
	}
	var all strings.Builder
	for _, w := range strings.Fields(msg) {
		w = strings.TrimRight(strings.TrimLeft(w, "`'\"("), "`'\"),;:!?.")
		if !strings.Contains(w, ".") || !filepath.IsLocal(w) {
			continue
		}
		p := filepath.Join(dir, w)
		if st, err := os.Stat(p); err != nil || !st.Mode().IsRegular() || st.Size() > 1<<20 {
			continue
		}
		b, _ := os.ReadFile(p)
		if !strings.ContainsFunc(string(b), func(r rune) bool { return r == ' ' || r == '\t' }) {
			all.WriteString(string(b) + "\n")
		}
	}
	return all.String()
}

func (c *chat) job(msg string) {
	rounds := c.pursue
	c.pursue = 0
	c.again.msg, c.again.sent, c.again.rounds = msg, "", rounds
	cl, p, ctxSize, win, err := c.client()
	if err != nil {
		c.say(term.Red, err.Error())
		return
	}
	sc, err := scope.Parse(c.cfg.Scope)
	if err != nil {
		c.say(term.Red, err.Error())
		return
	}
	// sticky for the conversation: follow-up messages talk about the same target
	net := c.net || sc.Mentions(msg)
	if !net && (portTalk.MatchString(msg) && sc.CheckURL("http://127.0.0.1/") == nil || sc.Mentions(c.targetLists(msg))) {
		net = !config.HostTools(context.Background(), p, nil) && tools.NetJailWorks() == nil
	}
	if net && config.HostTools(context.Background(), p, nil) { // asked every time: the server may have restarted
		c.say(term.Red, "not run: the model server "+p.Options.BaseURL+" was started with llama-server's --tools, so anything on this machine can run commands through it, and a network job could escape the sandbox that way. Restart it without --tools to work on URLs; messages that name no target still run.")
		return
	}
	if net {
		if err := tools.NetJailWorks(); err != nil {
			c.say(term.Red, "not run: this names a target, and the network sandbox doesn't work here: "+err.Error())
			return
		}
	}
	files := c.eng == nil && len(c.msgs) < 2 && (c.extra.Focus == tools.CTF || ownFiles(c.extra.Focus))
	if c.eng == nil {
		if err := c.begin(msg); err != nil {
			c.say(term.Red, err.Error())
			return
		}
		c.eng.Restore(context.Background(), c.msgs) // a resumed conversation's loaded tools and task list
	}
	e := c.eng
	e.Model = cl
	ctxSize, least := backups(c.cfg, cl, ctxSize, net, c.windowOf, func(note string) { c.say(term.Dim, note) }, func(why string) {
		c.endReply()
		c.say(term.Yellow, term.Cut(term.Clean(why), 300))
	})
	c.cl = cl
	e.Cfg.Ctx, e.Cfg.MaxSteps, e.Cfg.Effort = ctxSize, c.steps, c.effort
	e.Cfg.Reply = min(8192, ctxSize/4) // answers and written scripts run longer than a CTF step; every common API accepts 8192
	e.Cfg.AtOnce = c.cfg.AtOnce
	e.Cfg.Models = agentModels(c.cfg, e.Cfg.Agents, net, c.windowOf, c.apiKeys(), cl.Next, least)
	c.net = net
	e.Tools.Box.Net, e.Tools.Plan = c.net, c.mode == "plan"
	sent := msg
	if how := e.Tools.Offer(context.Background(), msg); how != "" {
		sent += "\n\n" + how
	}
	if files && e.Tools.Box.Dir == c.o.Cwd { // the challenge's files, or the evidence
		if how := filesKit(c.o.Home, c.o.Cwd, c.net); how != "" {
			sent += "\n\n" + how
		}
	}
	if e.Tools.Recalled != "" {
		c.say(term.Dim, "from memory: "+term.Clean(e.Tools.Recalled)+" (/recon shows the map)")
	}
	e.Sup.MaxCalls = jobCalls
	if e.Tools.Loaded("recon_lookup") {
		e.Cfg.MaxSteps = max(c.steps, reconSteps)
		if c.extra.WholeRecon {
			e.Sup.MaxCalls = reconCalls
		}
	}
	if rounds > 0 {
		e.Cfg.MaxSteps, e.Sup.MaxCalls = max(e.Cfg.MaxSteps, goalSteps), max(e.Sup.MaxCalls, goalCalls)
	}
	if len(c.extra.Accounts) > 1 && c.net && !c.hunting && huntTalk.MatchString(msg) && accessTalk.MatchString(msg) {
		c.hunting = true
		sent += "\n\n" + accessHow + "Several calls fit in one reply. Only what osm proves is a finding. Before you stop, name the addresses you haven't tried and try them."
	}
	if reportTalk.MatchString(msg) && !dupTalk.MatchString(msg) && len(report.From(e.State)) == 0 { // it starts a hunt to have something to write
		c.tell("Nothing is proven in this conversation yet, so there is no bug to report. Say so now, without looking around, and ask what to test")
	}
	if c.news != "" {
		sent += "\n\n" + c.news
		c.news = ""
	}
	if e.Tools.Plan {
		sent += "\n\nPlan mode: look with read-only tools, then reply with a numbered plan; change nothing."
	}
	e.State.Task = msg
	before := len(e.State.Execs)
	e.Tools.Resume() // the user read why osm stopped, and wrote again
	flags := c.extra.Focus == tools.CTF || flagTalk.MatchString(msg) || slices.ContainsFunc(c.msgs, func(m model.Msg) bool {
		return m.Role == "user" && flagTalk.MatchString(m.Content)
	})
	e.Cfg.NoFlagCheck = !flags
	e.Sup.Lessons = nil // lessons are about targets: no hint under the answer to anything else
	if flags || c.net {
		e.Sup.Lessons = lessonNames(c.extra.Lessons)
	}
	c.steps0 = e.State.Steps
	e.Sup.NewJob()
	e.Audit.Write("start", map[string]any{"task": msg, "model": c.modelName()})
	c.mu.Lock()
	c.step, c.win = 0, win
	c.mu.Unlock()
	c.reply, c.printed, c.streamed = "", 0, false

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	t0 := time.Now()
	done := make(chan struct{})
	var r turnResult
	g := &loop.Goal{Rounds: rounds, Prove: needsProof(msg)}
	if c.goOn != nil {
		g, c.goOn = c.goOn, nil
		g.Rounds = rounds
	}
	c.again.sent = sent
	c.shareTarget()
	go func() {
		defer close(done)
		defer func() { // a bug must not leave the terminal raw: report it, keep the session
			if p := recover(); p != nil {
				r = turnResult{bug: p}
			}
		}()
		if rounds > 0 {
			r.out, r.answer, r.err = e.Pursue(ctx, append(c.msgs, model.Msg{Role: "user", Content: sent}), g)
			if g.Status == "stopped" {
				r.stop = "killed"
			}
			return
		}
		r.out, r.answer, r.stop, r.err = e.Turn(ctx, append(c.msgs, model.Msg{Role: "user", Content: sent}))
		if r.err == nil && r.answer == "" && r.stop != "killed" { // out of steps or calls: the user still gets an answer
			r.out, r.answer, _, r.err = e.LastWord(ctx, r.out, "answer my request now with what you found so far, and say what is left.")
		}
	}()
	c.steer = true
	c.wait(cancel, done)
	c.steer = false
	c.atWork.Idle()
	if ctx.Err() != nil || r.stop == "killed" || r.err != nil || r.bug != nil { // not into a job that was stopped: back to the input line
		if left := c.takeAdded(); left != nil {
			c.line.Set(strings.TrimSpace(strings.Join(left, "\n") + "\n" + c.line.Text()))
		}
		c.queued = false
	}
	c.endReply() // a stopped reply's last partial line
	c.scr.Attention("is done: " + c.name())
	c.mu.Lock()
	c.say(term.Dim, fmt.Sprintf("done in %.1fs · %d step%s", time.Since(t0).Seconds(), c.step, map[bool]string{true: "s"}[c.step != 1]))
	c.mu.Unlock()
	if r.out != nil {
		c.msgs = r.out
		if r.answer == "" { // say why the request went unanswered, or the next message revives it
			why := cmp.Or(r.stop, "no answer")
			if r.bug != nil {
				why = "an osm error"
			} else if r.err != nil {
				why = "model server error"
			} else if r.stop == "killed" && ctx.Err() != nil {
				why = "stopped by the user"
			}
			c.msgs = append(c.msgs, model.Msg{Role: "assistant", Content: "(" + why + " before finishing this request)"})
		}
	}
	switch {
	case r.bug != nil:
		c.say(term.Red, fmt.Sprintf("internal error (a bug in osm, please report): %v", r.bug))
	case r.err != nil:
		c.say(term.Red, r.err.Error())              // the model client names the server in every error
		if errors.Is(r.err, syscall.ECONNREFUSED) { // a first run with no model server started yet, most often
			c.say(term.Dim, "nothing runs there: start the model server, /models to pick another, or /connect openrouter for free models")
		}
	case r.stop == "killed" && ctx.Err() != nil:
		c.say(term.Dim, "stopped ("+c.stopKey+")")
	case r.stop == "killed":
		c.say(term.Red, "stopped by the kill switch "+c.o.Kill)
	case r.stop != "":
		c.say(term.Dim, "stopped: "+r.stop)
	}
	if rounds > 0 && r.stop == "" && r.err == nil && r.bug == nil {
		c.say(map[bool]term.Style{true: term.Green, false: term.Yellow}[g.Status == "met"], term.Clean(g.Says()))
	}
	if left := e.Coverage(before); left != "" {
		c.say(term.Dim, term.Clean(left))
		c.tell("After your last answer the user was shown this:\n" + left)
	}
	solved := false
	if r.answer != "" {
		e.Tools.Conclude(msg, r.answer)
		if solved = len(g.Proven) > 0; rounds == 0 { // a goal's rounds went through the gate already
			solved = e.Gate(r.answer, e.State.Task) // the task: what the user typed, added during the job too
		}
	}
	// stale-decay bookkeeping, once per job
	lessons.RecordUse(c.extra.Lessons, e.State.Execs[before:], solved)
	c.lessonOffer() // verified flag = confirmation moment: offer the lesson, one keypress
	e.Audit.Write("end", map[string]any{"stop": r.stop, "wall_s": time.Since(t0).Seconds()})
	if b, err := json.Marshal(c.msgs); err == nil {
		os.WriteFile(filepath.Join(c.run, "conversation.json"), b, 0o600) // for /resume
	}
	if err := e.State.Save(); err != nil {
		c.say(term.Red, err.Error())
	}
	if e.Tools.Plan && r.answer != "" {
		if !c.yesNo("carry out this plan? y: yes · n: no") {
			c.say(term.Dim, "still in plan mode: refine the plan, or /mode to leave it")
			return
		}
		c.setMode(c.before)
		c.say(term.Dim, "mode: "+c.mode)
		c.job("Carry out the plan above.")
	}
}

const (
	viewHeadLines = 3   // lines shown collapsed
	viewMaxLines  = 120 // lines shown expanded; the rest lives in state.json / the spill file
)

// failedRE: osm refused the call, or its lookup got no answer.
var failedRE = regexp.MustCompile(`^(\(not run|\[step \d+, failed\])`)

// viewLines renders one tool event: collapsed = header + first 3 lines + "+N lines"; open = up to viewMaxLines
// and a "collapse" line. A click on its ● or on that line's ▴ toggles it. The ● is green, or red if the call failed.
func (c *chat) viewLines(v *toolView, w int) []string {
	s, in := c.scr, v.in
	name := toolName(v.tool)
	st, mark := term.Green, "" // the dot is the only button: a click anywhere else selects text
	switch r := v.res; {
	case r.Ran && r.Exit < 0:
		st, mark = term.Red, "  ✗ killed · "+took(r.Took)
	case r.Ran && r.Exit > 0:
		st, mark = term.Red, fmt.Sprintf("  ✗ exit %d · %s", r.Exit, took(r.Took))
	case r.Ran:
		mark = "  " + took(r.Took)
	case len(v.out) > 0 && failedRE.MatchString(v.out[0]):
		st = term.Red
	}
	dot := s.Style(map[bool]term.Style{true: term.Marked, false: st}[v.mark], "●") + s.Style(term.Bold, " "+name)
	if st != term.Red {
		st = term.Dim
	}
	input := ""
	if v.input != "" {
		input = "(" + term.Cut(v.input, w-term.StrWidth(name+mark)-4) + ")"
	}
	lines := []string{in + dot + s.Style(term.Plain, input) + s.Style(st, mark)}
	if v.cmd != nil { // the command, colored: the rest of a long one shows open
		sh := term.NewHighlighter("sh")
		more := ")"
		if len(v.cmd) > 1 {
			more = map[bool]string{true: "", false: "  … +" + nLines(len(v.cmd)-1) + ")"}[v.open]
		}
		lines[0] = in + dot + "(" + s.Code(sh, v.cmd[0], w-term.StrWidth(name+more+mark)-3) + s.Style(term.Dim, more) + s.Style(st, mark)
		if v.open {
			for i, l := range v.cmd[1:] {
				lines = append(lines, in+"      "+s.Code(sh, l, w-7)+map[bool]string{true: ")"}[i == len(v.cmd)-2])
			}
		}
	}
	head := len(lines)
	n := min(map[bool]int{true: viewMaxLines, false: viewHeadLines}[v.open], len(v.out))
	code := term.NewHighlighter(v.lang)
	for _, l := range v.out[:n] {
		num, text, numbered := strings.Cut(l, "\t")
		switch {
		case code == nil:
			lines = append(lines, s.Style(term.Dim, term.Cut(l, w-5)))
		case (v.tool == "read" || v.tool == "write") && numbered: // "12<tab>code": the number gray, the code colored
			lines = append(lines, s.Style(term.Dim, num+"\t")+s.Code(code, text, w-13))
		default:
			lines = append(lines, s.Code(code, l, w-5))
		}
	}
	v.more = v.open && (len(v.out) > viewHeadLines || len(v.cmd) > 1)
	switch {
	case !v.open && len(v.out) > n:
		lines = append(lines, s.Style(term.Dim, "… +"+nLines(len(v.out)-n)+" (click ● to expand)"))
	case v.more: // a second arrow at the bottom: a long open view collapses without scrolling back up
		hint := " click to collapse"
		if len(v.out) > n {
			hint += " · … +" + nLines(len(v.out)-n) + " in the run's state.json"
		}
		lines = append(lines, s.Style(term.Cyan, "▴")+s.Style(term.Dim, hint))
	}
	for i := head; i < len(lines); i++ { // the result hangs under its call
		lines[i] = in + map[bool]string{true: s.Style(term.Dim, "  ⎿  "), false: "     "}[i == head] + lines[i]
	}
	return lines
}

// addView prints a new tool event, the one Ctrl+O acts on (job goroutine).
func (c *chat) addView(v toolView, w int) {
	c.vmu.Lock()
	defer c.vmu.Unlock()
	lines := c.viewLines(&v, w)
	v.start, v.span = c.scr.Print(lines...), len(lines)
	if old := c.sel; old >= 0 && old < len(c.views) && c.views[old].mark {
		c.views[old].mark = false
		c.redrawView(old)
		v.start = c.scr.HistLen() - v.span
	}
	c.views = append(c.views, v)
	c.sel = len(c.views) - 1 // marked only once you move to it: Ctrl+O takes the newest
}

// selectView makes view i the one Ctrl+O acts on, moving the reversed ● there. Caller holds c.vmu.
func (c *chat) selectView(i int) {
	if old := c.sel; old != i && old >= 0 && old < len(c.views) {
		c.views[old].mark = false
		c.redrawView(old)
	}
	c.sel, c.views[i].mark = i, true
}

// redrawView re-renders view i in place and moves the views under it by the change in its length.
// Caller holds c.vmu.
func (c *chat) redrawView(i int) {
	v := &c.views[i]
	old := v.span
	v.span = c.scr.Splice(v.start, v.span, c.viewLines(v, c.o.Width()-len(v.in)))
	for j := range c.views {
		if c.views[j].start > v.start {
			c.views[j].start += v.span - old
		}
	}
	for j := range c.turns {
		if c.turns[j] > v.start {
			c.turns[j] += v.span - old
		}
	}
}

// jump scrolls to your previous (dir -1) or next (dir 1) message, from the window's top line; past the last
// one it returns to the live tail.
func (c *chat) jump(dir int) {
	top := c.scr.TopLine()
	c.vmu.Lock()
	to := -1
	for _, t := range c.turns {
		if dir < 0 && t < top || dir > 0 && t > top && to < 0 {
			to = t
		}
	}
	c.vmu.Unlock()
	switch {
	case to >= 0:
		c.scr.ScrollTo(to)
	case dir > 0:
		c.scr.Follow()
	}
}

// toggleView opens or closes view i in place. Ctrl+O on the selected one; a click on its header or last line.
func (c *chat) toggleView(i int) {
	c.vmu.Lock()
	defer c.vmu.Unlock()
	if i < 0 { // the one Ctrl+O acts on
		i = c.sel
	}
	if i < 0 || i >= len(c.views) {
		return
	}
	c.selectView(i)
	c.views[i].open = !c.views[i].open
	c.redrawView(i)
}

// navView moves the selection (Ctrl+B prev, Ctrl+N next) and re-prints the selected view collapsed.
func (c *chat) navView(dir int) {
	c.vmu.Lock()
	defer c.vmu.Unlock()
	if len(c.views) == 0 {
		return
	}
	c.selectView(min(max(c.sel+dir, 0), len(c.views)-1))
	c.views[c.sel].open = false // nav previews collapsed; Ctrl+O opens it
	c.redrawView(c.sel)
}

// openBrowser opens a link in the user's default browser; a variable so tests can stand in for it.
var openBrowser = func(url string) error {
	for _, cmd := range [][]string{{"xdg-open", url}, {"gio", "open", url}, {"sensible-browser", url}} {
		if path, err := exec.LookPath(cmd[0]); err == nil {
			x := exec.Command(path, cmd[1:]...)
			x.SysProcAttr = &syscall.SysProcAttr{Setsid: true} // a browser started here outlives osm's terminal
			if err = x.Start(); err == nil {
				go x.Wait()
			}
			return err
		}
	}
	return errors.New("no xdg-open found")
}

// clickView: a click on a view's button (● on its header, ▴ on its last line when open) toggles it; anywhere
// else the left button starts a selection (dragging highlights, the right button copies).
func (c *chat) clickView(x, y int) {
	p, ok := c.scr.At(x, y)
	c.scr.ClearSelection()
	c.dragging = false
	if !ok {
		return
	}
	if hit := c.arrowAt(p); hit >= 0 {
		c.toggleView(hit)
		return
	}
	c.anchor, c.dragging = p, true
}

// release: the left button goes up. After a drag it copies the highlighted text, which stays highlighted. Without one
// it was a click: on a link it opens the link. Not on the press, or a link could not be selected by dragging over it.
func (c *chat) release(x, y int) {
	was := c.dragging
	c.dragging = false
	p, ok := c.scr.At(x, y)
	if _, _, sel := c.scr.Selection(); was && sel {
		c.copied(c.scr.Yank(), "")
		return
	}
	if !was || !ok || p != c.anchor {
		return
	}
	if url := c.scr.LinkAt(x, y); url == "" {
		return
	} else if err := openBrowser(url); err != nil {
		c.notice = "could not open the link: " + err.Error()
	} else {
		c.notice = "opened in your browser: " + url
	}
}

// arrowAt: the view whose button (● on its header, ▴ on its last line when open) is at p, -1 if none.
func (c *chat) arrowAt(p term.Pos) int {
	c.vmu.Lock()
	defer c.vmu.Unlock()
	for i, v := range c.views {
		arrow := len([]rune(v.in)) // the ●'s rune in the header; the bottom ▴ is five further in
		if p.Line == v.start && p.Col == arrow || v.more && p.Line == v.start+v.span-1 && p.Col == arrow+5 {
			return i
		}
	}
	return -1
}

// blockText: a whole tool view as text, whatever is shown of it: the command, then all of its output (line
// numbers left out of a read or a write).
func blockText(v toolView) string {
	var b []string
	if v.cmd != nil {
		b = append(b, "$ "+strings.Join(v.cmd, "\n"))
	}
	for _, l := range v.out {
		if _, code, ok := strings.Cut(l, "\t"); ok && (v.tool == "read" || v.tool == "write") {
			l = code
		}
		b = append(b, l)
	}
	return strings.Join(b, "\n")
}

// dragTo extends the selection to the cell under the mouse (left button held); past the window's top or bottom
// it stops at the first or last row.
func (c *chat) dragTo(x, y int) {
	if !c.dragging {
		return
	}
	y = min(max(y, 1), c.scr.Rows())
	if p, ok := c.scr.At(x, y); ok && term.Together(c.anchor, p) {
		c.scr.Select(c.anchor, p)
	}
}

// toggleMouse hands the mouse to the terminal or takes it back (Ctrl+T). With the terminal
// owning it, selecting and Ctrl+Shift+C / Ctrl+Shift+V behave as in any terminal; osm's own
// clicks, wheel scrolling and drag-copy pause until Ctrl+T again.
func (c *chat) toggleMouse() {
	c.mouseOff = !c.mouseOff
	c.scr.Mouse(!c.mouseOff)
	if c.mouseOff {
		c.notice = "terminal mouse: drag to select, Ctrl+Shift+C copies · Ctrl+T back"
	} else {
		c.notice = "osm mouse: click, wheel and drag-copy are back"
	}
}

// copySelection copies the highlighted text and clears the highlight; false when nothing is highlighted, so Ctrl+C
// at the input line falls through to its usual meaning. While a job runs Ctrl+C only ever stops it: a highlight
// stays for as long as nobody clicks, and letting go of the mouse has copied it already.
func (c *chat) copySelection() bool {
	if _, _, ok := c.scr.Selection(); !ok {
		return false
	}
	c.copied(c.scr.Yank(), "")
	c.scr.ClearSelection()
	return true
}

// scroll moves the window: the wheel 3 rows a notch, PageUp/PageDown 10.
func (c *chat) scroll(k term.Code) {
	c.scr.Scroll(map[term.Code]int{term.WheelUp: 3, term.WheelDn: -3, term.PageUp: 10, term.PageDn: -10}[k])
}

// status: what goes in front of the hint line: the last copy's note, or that the window is scrolled up.
func (c *chat) status() string {
	switch {
	case c.notice != "":
		return c.notice + " · "
	case c.scr.Offset() > 0:
		return "↑ scrolled up (wheel / PageDown to follow) · "
	}
	return ""
}

// rightClick copies what is highlighted and ends the highlight; with nothing highlighted, it pastes. Where the copy
// landed shows on the status line; it is in ~/.osm/clipboard.txt too, for when no clipboard takes it.
func (c *chat) rightClick(x, y int) {
	if p, ok := c.scr.At(x, y); ok { // on an arrow: the whole block, all of its output, not only what shows
		if i := c.arrowAt(p); i >= 0 {
			c.vmu.Lock()
			text := blockText(c.views[i])
			c.vmu.Unlock()
			c.copied(c.scr.Copy(term.Clean(text)), "the whole block, ") // pasted into a shell, an escape in a tool's output could end the paste and type
			return
		}
	}
	if _, _, ok := c.scr.Selection(); ok {
		c.copied(c.scr.Yank(), "")
		c.scr.ClearSelection()
		return
	}
	c.paste()
}

// paste puts the clipboard's text on the input line, never sending it. Without a clipboard, as on a server: osm's last copy.
func (c *chat) paste() {
	if c.answer != nil || c.queued { // no key reaches the input line now
		return
	}
	c.notice = ""
	text := term.Clipboard()
	if text == "" {
		b, _ := os.ReadFile(filepath.Join(c.o.Home, ".osm", "clipboard.txt"))
		if text = string(b); text == "" {
			c.notice = "nothing to paste"
			return
		}
		c.notice = "the clipboard gave no text: pasted osm's last copy"
	}
	text = strings.TrimRight(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	c.line.Handle(term.Key{Code: term.Paste, Text: text})
}

// copied keeps a copy for /clip and ~/.osm/clipboard.txt and says on the status line where it went.
func (c *chat) copied(r term.YankResult, what string) {
	if r.Text == "" {
		return
	}
	c.lastYank = r
	_ = os.WriteFile(filepath.Join(c.o.Home, ".osm", "clipboard.txt"), []byte(r.Text), 0o600)
	where := "terminal (OSC 52)"
	if r.Sys != "" || r.Tmux != "" {
		where = strings.Trim(r.Sys+" + "+r.Tmux, " +")
	}
	size := fmt.Sprintf("%d chars", len([]rune(r.Text)))
	if n := strings.Count(r.Text, "\n") + 1; n > 1 {
		size = nLines(n)
	}
	c.notice = "✓ copied " + what + size + " to " + where
}

// clip prints the last copy (or the file on disk), for when the
// clipboard paths all misbehave.
func (c *chat) clip() {
	if c.lastYank.Text != "" {
		c.say(term.Dim, "last copy ("+strings.Join([]string{"osc52", c.lastYank.Tmux, c.lastYank.Sys}, " + ")+"):")
		c.scr.Print(strings.Split(strings.TrimRight(term.Clean(c.lastYank.Text), "\n"), "\n")...)
		return
	}
	b, err := os.ReadFile(filepath.Join(c.o.Home, ".osm", "clipboard.txt"))
	if err != nil {
		c.say(term.Dim, "nothing copied yet: left-drag to highlight, right click to copy")
		return
	}
	c.say(term.Dim, "last copy (~/.osm/clipboard.txt):")
	c.scr.Print(strings.Split(strings.TrimRight(term.Clean(string(b)), "\n"), "\n")...)
}

// render shows the engine's progress. Everything from the model or a tool goes through Style (cleaned).
func (c *chat) render(ev loop.Event) {
	s, w := c.scr, c.o.Width()
	switch ev.Kind {
	case "step":
		if ev.Sub == 0 { // the reply being streamed is the main agent's
			c.endReply()
		}
		c.mu.Lock()
		c.spent.calls, c.spent.in, c.spent.out = c.spent.calls+1, c.spent.in+ev.Prompt, c.spent.out+ev.Gen
		if ev.Sub == 0 { // a helper's steps and context aren't the conversation's
			c.step, c.used, c.tps, c.gen = ev.Step-c.steps0, ev.Prompt+ev.Gen, ev.TPS, 0
		}
		c.mu.Unlock()
	case "tool":
		if first, _, _ := strings.Cut(ev.Out, "\n"); ev.Tool == "prove_change" && strings.HasPrefix(first, "NOT PUT BACK") {
			c.say(term.Red, "✗ "+first)
		}
		if ev.Sub != 0 { // several run at once: /agents N shows a helper's calls, together
			_, _, _, ok := fileView(ev.Tool, ev.Args, ev.Out)
			c.sideEvent(ev, ok)
			return
		}
		c.showCall(ev, "")
	case "user":
		c.echo(ev.Text)
	case "answer":
		if !c.streamed && ev.Sub == 0 { // a helper's report shows under its delegate line
			s.Print(append([]string{""}, c.said(s.Markdown(ev.Text, w-2), 0)...)...)
		}
	case "verdict":
		if ok, seen := c.verdicts[ev.Verdict.Claim]; seen && ok == ev.Verdict.OK {
			return
		}
		if c.verdicts == nil {
			c.verdicts = map[string]bool{}
		}
		c.verdicts[ev.Verdict.Claim] = ev.Verdict.OK
		c.sideEvent(ev, false)
		if v := ev.Verdict; v.OK {
			c.say(term.Green, fmt.Sprintf("✓ %s verified (proof %s)", v.Claim, v.ExecID))
		} else {
			c.say(term.Red, fmt.Sprintf("✗ %s not verified: %s", v.Claim, v.Reason))
		}
	case "note":
		if ev.Sub == 0 {
			c.say(term.Dim, ev.Text)
		}
	}
}

// showCall prints one tool call as a view, indented by in (a helper's).
func (c *chat) showCall(ev loop.Event, in string) {
	v := toolView{in: in, tool: ev.Tool, input: toolInput(ev.Tool, ev.Args),
		out: strings.Split(strings.TrimRight(ev.Out, "\n"), "\n")}
	v.n = len(v.out)
	v.open = ev.Tool == "tasks" // the list is for the user: all of it
	v.cmd, v.lang, v.res = shellCmd(ev.Tool, ev.Args), outLang(ev.Tool, ev.Args, ev.Out), ev.Result
	input, lines, lang, ok := fileView(ev.Tool, ev.Args, ev.Out)
	if ok {
		v.input, v.out, v.lang = input, lines, lang
	}
	if in == "" {
		c.scr.Print("")
	}
	c.addView(v, c.o.Width()-len(in))
	if in == "" {
		c.sideEvent(ev, ok)
	}
}

// busy: the status line says what the model server said while a job waits for it.
func (c *chat) busy(why string) {
	c.endReply() // a reply cut in the middle: the next one starts on a line of its own
	c.mu.Lock()
	defer c.mu.Unlock()
	c.phase = term.Cut(term.Clean(why), 90)
}

// stream shows a reply while it is generated (job goroutine): its complete lines as markdown, thinking as status.
func (c *chat) stream(think bool, text string) {
	c.mu.Lock()
	c.phase = map[bool]string{true: "thinking", false: "writing"}[think]
	c.gen += len(text)
	c.mu.Unlock()
	if think {
		return
	}
	c.reply += text
	if i := strings.LastIndexByte(c.reply, '\n'); i >= 0 {
		done := c.reply[:i]
		c.showReply(done[:term.TableEnd(done)]) // a table shows once complete: its widths depend on its last row
	}
}

// showReply prints the rendered lines of text not on screen yet; a complete line's rendering never changes.
func (c *chat) showReply(text string) {
	if strings.TrimSpace(text) == "" {
		return
	}
	lines := c.scr.Markdown(strings.TrimLeft(text, "\n"), c.o.Width()-2)
	if len(lines) > c.printed {
		if c.printed == 0 {
			c.scr.Print("")
		}
		c.scr.Print(c.said(lines[c.printed:], c.printed)...)
		c.printed = len(lines)
	}
}

// said marks the model's own words: a ● in front of the first line, the others under it. from: the first one's number.
func (c *chat) said(lines []string, from int) []string {
	out := make([]string, len(lines))
	for i, l := range lines {
		if out[i] = "  " + l; from+i == 0 {
			out[i] = "● " + l
		} else if l == "" {
			out[i] = ""
		}
	}
	return out
}

// endReply: the reply is complete (or stopped); print its last line.
func (c *chat) endReply() {
	c.showReply(c.reply)
	c.streamed = c.printed > 0
	c.reply, c.printed = "", 0
	c.mu.Lock()
	c.phase = ""
	c.mu.Unlock()
}

// shellCmd: run_shell's command, line by line; nil for other tools.
func shellCmd(tool, args string) []string {
	var a struct{ Command string }
	if tool != "run_shell" || json.Unmarshal([]byte(args), &a) != nil || strings.TrimSpace(a.Command) == "" {
		return nil
	}
	return strings.Split(strings.TrimSpace(a.Command), "\n")
}

// outLang: the language of a tool's output when osm can tell: a file read (or cat/head/tail/sed of one) by its
// extension, or JSON. "" leaves it gray.
func outLang(tool, args, out string) string {
	var a struct{ Path, Command string }
	json.Unmarshal([]byte(args), &a)
	f := strings.Fields(a.Command)
	switch {
	case tool == "read":
		return filepath.Ext(a.Path)
	case tool == "run_shell" && (strings.HasPrefix(a.Command, "git diff") || strings.HasPrefix(a.Command, "git show") || strings.HasPrefix(a.Command, "diff ")):
		return "diff"
	case tool == "run_shell" && len(f) > 1 && slices.Contains([]string{"cat", "head", "tail", "sed"}, f[0]) &&
		!strings.ContainsAny(a.Command, "|;&<>$`\n") && term.NewHighlighter(filepath.Ext(f[len(f)-1])) != nil:
		return filepath.Ext(f[len(f)-1])
	}
	t := strings.TrimSpace(out)
	if strings.HasPrefix(t, `{"`) || strings.HasPrefix(t, "[{") || strings.HasPrefix(t, "[") && json.Valid([]byte(t)) {
		return "json"
	}
	return ""
}

// toolName: a tool's name for the reader: "Bash", "Recon lookup". An MCP server's tool keeps its own.
func toolName(tool string) string {
	if n := map[string]string{"run_shell": "Bash", "edit": "Update", "http_request": "HTTP", "delegate": "Agent"}[tool]; n != "" {
		return n
	}
	if tool == "" || strings.Contains(tool, "__") {
		return tool
	}
	return strings.ToUpper(tool[:1]) + strings.ReplaceAll(tool[1:], "_", " ")
}

// toolInput: what the call does, in a reader's words (the command, METHOD URL), not raw JSON.
func toolInput(tool, args string) string {
	var a map[string]any
	json.Unmarshal([]byte(args), &a)
	switch {
	case len(a) == 0:
		return strings.Trim(args, "{} ")
	case tool == "recon_note" && a["id"] != nil && a["claim"] == nil:
		return strings.TrimSpace(fmt.Sprintf("#%v %v", a["id"], cmp.Or(a["verdict"], any(""))))
	case tool == "run_shell" && a["command"] != nil:
		first, rest, more := strings.Cut(strings.TrimSpace(fmt.Sprint(a["command"])), "\n")
		if more {
			first += "  (+" + nLines(strings.Count(rest, "\n")+1) + ")"
		}
		return first
	case tool == "http_request" && a["url"] != nil:
		return strings.ToUpper(fmt.Sprint(a["method"])) + " " + fmt.Sprint(a["url"])
	case tool == "recon_lookup" && a["source"] != nil:
		return fmt.Sprint(a["source"], ": ", a["about"])
	case tool == "recon_map":
		s, _ := a["about"].(string)
		q, _ := a["ask"].(string)
		return strings.TrimSpace(q + " " + s)
	case tool == "nuclei" && a["url"] != nil:
		return fmt.Sprint(a["check"], ": ", a["url"])
	case tool == "delegate" && a["task"] != nil:
		if s, _ := a["title"].(string); s != "" {
			return s
		}
		return fmt.Sprint(a["task"])
	case tool == "tasks":
		items, _ := a["items"].([]any)
		return fmt.Sprintf("%d items", len(items))
	}
	for _, k := range []string{"path", "pattern", "name", "command", "targets", "claim", "id"} {
		if a[k] != nil {
			return fmt.Sprint(a[k])
		}
	}
	return args
}
