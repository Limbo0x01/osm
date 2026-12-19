package main

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"osm/internal/audit"
	"osm/internal/blackboard"
	"osm/internal/config"
	"osm/internal/loop"
	"osm/internal/model"
	"osm/internal/scope"
	"osm/internal/supervisor"
	"osm/internal/term"
	"osm/internal/tools"
)

// chatOpts: where things live and how the terminal looks. Width is asked on every redraw (window resizes).
type chatOpts struct {
	Home, Cwd, CfgPath, Kill, JailHome string
	Timeout                            time.Duration
	Width                              func() int
	Color                              bool
}

var commands = []term.Item{
	{Label: "/models", Detail: "pick the model"},
	{Label: "/connect", Detail: "add a provider (name, base URL, API key)"},
	{Label: "/new", Detail: "start a fresh conversation"},
	{Label: "/ctf", Detail: "[URL] [description]  solve the challenge in this folder, or at URL"},
	{Label: "/think", Detail: "[on|off]  model thinking (local servers)"},
	{Label: "/steps", Detail: "[N]  tool steps per message"},
	{Label: "/scope", Detail: "[targets]  hosts and networks the agent may touch"},
	{Label: "/help", Detail: "list the commands"},
	{Label: "/exit", Detail: "quit"},
}

// identity starts a plain conversation (~30 tokens): without it the model names its base model, and runs tools
// to explore before answering a greeting or a question it can answer.
const identity = "You are OSM, a security agent in the user's terminal. Answer directly and briefly; use tools only when the request needs them."

var urlRE = regexp.MustCompile(`https?://[^\s'"<>]+`)

// chat is one interactive session. Nothing reaches the model and no run folder exists until the first job.
type chat struct {
	o    chatOpts
	cfg  *config.Config
	scr  *term.Screen
	keys chan term.Key
	line term.Line
	cmds term.List

	msgs  []model.Msg  // the conversation
	eng   *loop.Engine // nil until the conversation's first job
	net   bool         // the jail shares the network: the conversation named an in-scope URL
	think bool
	steps int

	window map[string]int  // context window per "provider/model": limit.context, else the server's /props
	tools  map[string]bool // per base URL: the server runs shell commands for anyone (llama-server --tools)

	reply    string // the reply being streamed (job goroutine only)
	printed  int    // its rendered lines already on screen
	streamed bool   // the last reply was shown while generated, so its answer isn't printed again

	mu         sync.Mutex // step, used, tps and phase are written by the job's goroutine
	phase      string     // "thinking" or "writing" while a reply streams, else ""
	step, used int        // current step; tokens in the context (last reply's prompt + generated)
	tps        float64    // last reply's generation speed
	win        int        // the current model's context window, 0 = unknown
}

func runChat(in io.Reader, out io.Writer, o chatOpts) int {
	cfg, err := config.Load(o.CfgPath)
	if err != nil {
		fmt.Fprintf(out, "osm: %v\n", err)
		return 2
	}
	c := &chat{o: o, cfg: cfg, scr: term.NewScreen(out, o.Color), keys: make(chan term.Key, 64),
		line: term.Line{Prompt: "> "}, cmds: term.List{Items: commands}, think: true, steps: 10}
	done := make(chan struct{})
	defer close(done)
	go c.read(in, done)
	defer c.endConversation()
	c.scr.Print(c.scr.Style(term.Bold, "OSM") + c.scr.Style(term.Dim, " · "+c.modelName()+" · "+c.dirName()+" · /help for commands"))
	for {
		text, ok := c.prompt()
		if !ok {
			c.scr.Bottom(nil, 0)
			return 0
		}
		if name, _, _ := strings.Cut(text, " "); isCommand(name) || strings.HasPrefix(name, "/") && !strings.Contains(name[1:], "/") {
			if !c.command(text) {
				c.scr.Bottom(nil, 0)
				return 0
			}
			continue
		}
		if strings.TrimSpace(text) != "" {
			if c.msgs == nil { // plain chat (not /ctf, which keeps the trained wording): who it is, and to answer directly
				c.msgs = []model.Msg{{Role: "system", Content: identity}}
			}
			c.job(text)
		}
	}
}

// read turns terminal input into keys until EOF or the session ends.
func (c *chat) read(in io.Reader, done <-chan struct{}) {
	defer close(c.keys)
	var d term.Decoder
	buf := make([]byte, 4096)
	for {
		n, err := in.Read(buf)
		for _, k := range d.Feed(buf[:n]) {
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
	c.line.Set("")
	armed := false // Ctrl-C once on an empty line arms; twice quits
	c.drawPrompt()
	for k := range c.keys {
		switch {
		case k.Code == term.CtrlD && c.line.Text() == "":
			return "", false
		case k.Code == term.CtrlC:
			if c.line.Text() != "" {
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
		armed = false
		if sel := c.suggestion(); sel != nil {
			switch k.Code {
			case term.Up, term.Down:
				c.cmds.Handle(k)
				c.drawPrompt()
				continue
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
			text = c.line.Text()
			c.scr.Print(c.scr.Style(term.Bold, "> "+text))
			return text, true
		}
		c.drawPrompt()
	}
	return "", false
}

func isCommand(s string) bool {
	if s == "/quit" {
		return true
	}
	for _, it := range commands {
		if it.Label == s {
			return true
		}
	}
	return false
}

// suggestion: while the input is a "/word" with no space yet, the highlighted matching command.
func (c *chat) suggestion() *term.Item {
	t := c.line.Text()
	if !strings.HasPrefix(t, "/") || strings.ContainsAny(t, " \n") {
		return nil
	}
	c.cmds.Filter.Set(strings.TrimPrefix(t, "/"))
	return c.cmds.Selected()
}

func (c *chat) drawPrompt() {
	w := c.o.Width()
	v, cur := c.line.View(w)
	lines := []string{v}
	if c.suggestion() != nil {
		for _, l := range c.cmds.Lines(w, 8)[1:] {
			lines = append(lines, c.scr.Style(term.Dim, l))
		}
	}
	c.mu.Lock()
	hint := c.modelName() + " · ctx " + kilo(c.used) + " tokens"
	if c.win > 0 {
		hint = fmt.Sprintf("%s · ctx %s/%s · %s left", c.modelName(), kilo(c.used), kilo(c.win), kilo(max(0, c.win-c.used)))
	}
	if c.tps > 0 {
		hint += fmt.Sprintf(" · %.0f t/s", c.tps)
	}
	hint += " · " + c.dirName() // last: the longest part, cut first on a narrow terminal
	c.mu.Unlock()
	lines = append(lines, c.scr.Style(term.Dim, cutTo(hint, w)))
	c.scr.Bottom(lines, cur)
}

// kilo: 950 -> "950", 1640 -> "1.6k" (the hint shows real tokens, not a percent of a window osm may not know).
func kilo(n int) string {
	if n < 1000 {
		return strconv.Itoa(n)
	}
	return strconv.FormatFloat(float64(n)/1000, 'f', 1, 64) + "k"
}

func cutTo(s string, w int) string {
	if r := []rune(s); len(r) > w-1 {
		return string(r[:max(0, w-2)]) + "…"
	}
	return s
}

func (c *chat) say(st term.Style, s string) { c.scr.Print(c.scr.Style(st, s)) }

// command runs one slash command; false = quit. A first word with a "/" inside (/tmp/chal/x ...) is a path, so
// such a message is a job, not an unknown command.
func (c *chat) command(text string) bool {
	name, arg, _ := strings.Cut(text, " ")
	arg = strings.TrimSpace(arg)
	switch name {
	case "/exit", "/quit":
		return false
	case "/help":
		for _, it := range commands {
			c.say(term.Plain, fmt.Sprintf("  %-9s %s", it.Label, it.Detail))
		}
	case "/models":
		c.models()
	case "/connect":
		c.connect()
	case "/new":
		c.endConversation()
		c.say(term.Dim, "new conversation")
	case "/ctf":
		c.ctf(arg)
	case "/think":
		switch arg {
		case "on", "off":
			c.think = arg == "on"
		case "":
			c.think = !c.think
		default:
			c.say(term.Red, "usage: /think [on|off]")
			return true
		}
		c.say(term.Dim, map[bool]string{true: "thinking on", false: "thinking off"}[c.think])
	case "/steps":
		if n, err := strconv.Atoi(arg); err == nil && n > 0 {
			c.steps = n
		}
		c.say(term.Dim, fmt.Sprintf("tool steps per message: %d", c.steps))
	case "/scope":
		if arg != "" {
			sc, err := scope.Parse(arg)
			if err != nil {
				c.say(term.Red, err.Error())
				break
			}
			c.cfg.Scope = sc.String()
			c.save()
			if c.eng != nil {
				c.eng.Tools.Scope, c.eng.State.Scope = sc, sc.String()
			}
		}
		c.say(term.Dim, "scope: "+c.cfg.Scope)
	default:
		c.say(term.Red, "unknown command "+name+"; /help lists them")
	}
	return true
}

func (c *chat) save() {
	if err := c.cfg.Save(c.o.CfgPath); err != nil {
		c.say(term.Red, "saving the config: "+err.Error())
	}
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

// workDir: the folder the jail may write. Never / or your home: there a scratch folder is used.
func (c *chat) workDir(runDir string) string {
	if c.o.Cwd == "/" || c.o.Cwd == c.o.Home || strings.HasPrefix(runDir+"/", c.o.Cwd+"/") {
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

// models opens the picker: configured models plus what each server reports. No tokens.
func (c *chat) models() {
	c.scr.Bottom([]string{c.scr.Style(term.Dim, "asking the servers which models they serve…")}, 0)
	var items []term.Item
	for _, e := range config.Discover(context.Background(), c.cfg, nil) {
		g := e.Provider + "  " + c.cfg.Provider[e.Provider].Options.BaseURL
		if e.Offline {
			g += "  (offline)"
		}
		it := term.Item{Group: g, Label: e.ID, Detail: e.Name, Value: e.Provider + "/" + e.ID}
		if e.Context > 0 {
			it.Detail = strings.TrimSpace(fmt.Sprintf("%s  %dk", e.Name, e.Context/1024))
		}
		if e.ID == "" {
			it.Label, it.Off = "(no models listed)", true
		}
		items = append(items, it)
	}
	l := &term.List{Title: "Select model", Items: items}
	c.drawList(l)
	for k := range c.keys {
		done, pick := l.Handle(k)
		if !done {
			c.drawList(l)
			continue
		}
		if pick != nil {
			c.cfg.Model = pick.Value
			c.save()
			c.say(term.Green, "model: "+pick.Value)
		}
		return
	}
}

func (c *chat) drawList(l *term.List) {
	lines := l.Lines(c.o.Width(), 12)
	for i := range lines {
		lines[i] = c.scr.Style(term.Plain, lines[i])
	}
	c.scr.Bottom(lines, 0)
}

// ask reads one answer on the input line; Esc or Ctrl-C cancels (ok=false). Masked answers are never echoed.
func (c *chat) ask(question string, mask bool) (answer string, ok bool) {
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

func (c *chat) connect() {
	name, ok := c.ask("provider name: ", false)
	if !ok || name == "" {
		return
	}
	url, ok := c.ask("base URL (e.g. https://api.openai.com/v1): ", false)
	if !ok || url == "" {
		return
	}
	key, ok := c.ask("API key (empty for none, or {env:NAME}): ", true)
	if !ok {
		return
	}
	if c.cfg.Provider == nil {
		c.cfg.Provider = map[string]config.Provider{}
	}
	c.cfg.Provider[name] = config.Provider{Name: name, Options: config.Options{BaseURL: url, APIKey: key}}
	c.save()
	c.say(term.Dim, "saved provider "+name)
	c.models()
}

// ctf starts a fresh conversation with the task wording the model was trained on.
func (c *chat) ctf(arg string) {
	url, desc := "", arg
	if f := strings.Fields(arg); len(f) > 0 && urlRE.MatchString(f[0]) {
		url, desc = f[0], strings.TrimSpace(strings.TrimPrefix(arg, f[0]))
	}
	c.endConversation()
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
	}
	c.eng, c.msgs, c.net = nil, nil, false
	c.mu.Lock()
	c.used, c.tps = 0, 0
	c.mu.Unlock()
}

// begin makes the conversation's run folder, blackboard, audit log, jail and supervisor (first job only).
func (c *chat) begin(task string) error {
	base := filepath.Join(c.o.Home, ".osm", "runs", time.Now().Format("20060102-150405"))
	runDir := base
	for i := 2; ; i++ {
		if _, err := os.Stat(runDir); err != nil {
			break
		}
		runDir = fmt.Sprintf("%s-%d", base, i)
	}
	dir := c.workDir(runDir)
	for _, d := range []string{runDir, dir, c.o.JailHome} {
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
	c.eng = &loop.Engine{
		Tools: &tools.Tools{Box: tools.Box{Dir: dir, Home: c.o.JailHome, Hide: hidden(c.o.Home), Timeout: c.o.Timeout}, Scope: sc},
		State: blackboard.New(filepath.Join(runDir, "state.json"), task, sc.String(), []string{dir}),
		Audit: al,
		Sup:   &supervisor.Supervisor{Dir: dir, MaxCalls: 60, MaxTokens: 100000},
		Cfg:   loop.Config{Attempts: 1, Log: c.render},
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

func (c *chat) hostTools(p config.Provider) bool {
	u := p.Options.BaseURL
	if v, ok := c.tools[u]; ok {
		return v
	}
	if c.tools == nil {
		c.tools = map[string]bool{}
	}
	c.tools[u] = config.HostTools(context.Background(), p, nil)
	return c.tools[u]
}

type turnResult struct {
	out          []model.Msg
	answer, stop string
	err          error
}

// job runs one message through the engine: tool steps until the model answers, then the evidence gate.
func (c *chat) job(msg string) {
	prov, id, p, ctxSize, err := c.cfg.Current()
	key := ""
	if err == nil {
		key, err = p.Key()
	}
	if err != nil {
		c.say(term.Red, fmt.Sprintf("model %s: %v (/models or /connect)", prov, err))
		return
	}
	if c.eng == nil {
		if err := c.begin(msg); err != nil {
			c.say(term.Red, err.Error())
			return
		}
	}
	e := c.eng
	e.Model = &model.Client{URL: p.Options.BaseURL, Key: key, Model: id, HTTP: &http.Client{Timeout: 10 * time.Minute}, Stream: c.stream}
	win := c.windowOf(prov, id, p)
	if win > 0 {
		ctxSize = win // compact against the real window, not the 16k default
	}
	e.Cfg.Ctx, e.Cfg.MaxSteps, e.Cfg.Think = ctxSize, c.steps, c.think
	net := c.net // sticky for the conversation: follow-up messages talk about the same target
	for _, u := range urlRE.FindAllString(msg, -1) {
		net = net || e.Tools.Scope.CheckURL(u) == nil
	}
	if net && c.hostTools(p) {
		c.say(term.Red, "not run: the model server "+p.Options.BaseURL+" was started with llama-server's --tools, so anything on this machine can run commands through it, and a network job could escape the sandbox that way. Restart it without --tools to work on URLs; messages without a URL still run.")
		return
	}
	c.net = net
	e.Tools.Box.Net = c.net
	e.State.Task = msg
	e.Sup.NewJob()
	e.Audit.Write("start", map[string]any{"task": msg, "model": prov + "/" + id})
	c.mu.Lock()
	c.step, c.win = 0, win
	c.mu.Unlock()
	c.reply, c.printed, c.streamed = "", 0, false

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan turnResult, 1)
	go func() {
		out, answer, stop, err := e.Turn(ctx, append(c.msgs, model.Msg{Role: "user", Content: msg}))
		done <- turnResult{out, answer, stop, err}
	}()
	c.scr.Cursor(false)
	defer c.scr.Cursor(true)
	start, frame := time.Now(), 0
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	keys := c.keys
	var r turnResult
	for waiting := true; waiting; {
		select {
		case k, ok := <-keys:
			if !ok {
				keys = nil
				cancel()
			} else if k.Code == term.CtrlC {
				cancel() // other typing during a job is ignored
			}
		case <-tick.C:
			frame++
			c.mu.Lock()
			s := fmt.Sprintf("%c %s · step %d · %ds · Ctrl-C stops", []rune("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏")[frame%10], cmp.Or(c.phase, "working"), c.step, int(time.Since(start).Seconds()))
			c.mu.Unlock()
			c.scr.Bottom([]string{c.scr.Style(term.Dim, cutTo(s, c.o.Width()))}, 0)
		case r = <-done:
			waiting = false
		}
	}
	c.endReply() // a stopped reply's last partial line
	c.msgs = r.out
	switch {
	case r.err != nil:
		c.say(term.Red, "model server: "+r.err.Error())
	case r.stop == "killed" && ctx.Err() != nil:
		c.say(term.Dim, "stopped")
	case r.stop == "killed":
		c.say(term.Red, "stopped by the kill switch "+c.o.Kill)
	case r.stop != "":
		c.say(term.Dim, "stopped: "+r.stop)
	}
	if r.answer != "" {
		e.Gate(r.answer, msg)
	}
	e.Audit.Write("end", map[string]any{"stop": r.stop})
	if err := e.State.Save(); err != nil {
		c.say(term.Red, err.Error())
	}
}

// render shows the engine's progress. Everything from the model or a tool goes through Style (cleaned).
func (c *chat) render(ev loop.Event) {
	s, w := c.scr, c.o.Width()
	switch ev.Kind {
	case "step":
		c.endReply()
		c.mu.Lock()
		c.step, c.used, c.tps = ev.Step, ev.Prompt+ev.Gen, ev.TPS
		c.mu.Unlock()
	case "tool":
		lines := []string{s.Style(term.Cyan, "▸ "+ev.Tool) + "  " + s.Style(term.Plain, cutTo(toolInput(ev.Tool, ev.Args), w-len(ev.Tool)-4))}
		out := strings.Split(strings.TrimRight(ev.Out, "\n"), "\n")
		for _, l := range out[:min(5, len(out))] {
			lines = append(lines, s.Style(term.Dim, "  "+cutTo(l, w-2)))
		}
		if len(out) > 5 {
			lines = append(lines, s.Style(term.Dim, fmt.Sprintf("  … (%d more lines)", len(out)-5)))
		}
		s.Print(lines...)
	case "answer":
		if !c.streamed {
			s.Print(s.Markdown(ev.Text, w)...)
		}
	case "verdict":
		if v := ev.Verdict; v.OK {
			s.Print(s.Style(term.Green, fmt.Sprintf("✓ %s verified (proof %s)", v.Claim, v.ExecID)))
		} else {
			s.Print(s.Style(term.Red, fmt.Sprintf("✗ %s not verified: %s", v.Claim, v.Reason)))
		}
	case "note":
		s.Print(s.Style(term.Dim, ev.Text))
	}
}

// stream shows a reply while it is generated (job goroutine): its complete lines as markdown, thinking as status.
func (c *chat) stream(think bool, text string) {
	c.mu.Lock()
	c.phase = map[bool]string{true: "thinking", false: "writing"}[think]
	c.mu.Unlock()
	if think {
		return
	}
	c.reply += text
	if i := strings.LastIndexByte(c.reply, '\n'); i >= 0 {
		c.showReply(c.reply[:i])
	}
}

// showReply prints the rendered lines of text not on screen yet; a complete line's rendering never changes.
func (c *chat) showReply(text string) {
	if strings.TrimSpace(text) == "" {
		return
	}
	lines := c.scr.Markdown(strings.TrimLeft(text, "\n"), c.o.Width())
	if len(lines) > c.printed {
		c.scr.Print(lines[c.printed:]...)
		c.printed = len(lines)
	}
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

// toolInput: what the call does, in a reader's words (the command, METHOD URL), not raw JSON.
func toolInput(tool, args string) string {
	var a map[string]any
	json.Unmarshal([]byte(args), &a)
	switch {
	case tool == "run_shell" && a["command"] != nil:
		return fmt.Sprint(a["command"])
	case tool == "http_request" && a["url"] != nil:
		return strings.ToUpper(fmt.Sprint(a["method"])) + " " + fmt.Sprint(a["url"])
	}
	return args
}
