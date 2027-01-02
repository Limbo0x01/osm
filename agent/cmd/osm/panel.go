package main

import (
	"bytes"
	"cmp"
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"osm/internal/blackboard"
	"osm/internal/config"
	"osm/internal/graph"
	"osm/internal/recon"
	"osm/internal/term"
	"osm/internal/tools"
)

// The panel is osm in the browser (/graph). Its console is the terminal's own screen, and what is typed or clicked there goes
// to the key loop, so every command, menu and question of the terminal is there too and follows the same rules. Around it
// stand the graph and what osm is doing. Whoever has its address can do what you can do in the terminal: see graph.Serve.

//go:embed panel
var panelFiles embed.FS

type panel struct {
	c      *chat // from the server's goroutines: only what locks itself (scr, keys, shared), and o
	url    string
	close  func()
	window bool // the graph has a window of its own too
	cards  bool // it opened for the mission's cards, and /graph hasn't been used yet
	view   atomic.Pointer[panelView]
	graph  atomic.Pointer[http.Handler]

	mu         sync.Mutex
	kind, name string // the node picked in the graph
}

// panelView is what osm is doing now. The key loop makes it (publish), so nothing here is shared. No secrets: accounts are names.
type panelView struct {
	Version, Model, Mode, Think string
	Workspace                   string
	Workspaces                  []string
	Mission, Startup            string // what the workspace is for, and what osm starts with
	Choosing                    bool   // osm asks for the mission
	Scope, Accounts, Rules      []string
	Tasks                       []blackboard.Task
	Findings                    []panelFinding
	Files                       []string
	Helpers, Jobs               []panelWork
	Target                      string // whose graph is open
	Busy                        string // what the running job does, "" when osm waits for the user
	Queued                      string // the input line that is sent when the job is done
	Used, Window, In, Out       int    // tokens
	Question                    *panelQuestion
	Menu                        bool // a menu or a question has the keys: command lines have to wait

	state *blackboard.State // the evidence
}

type panelFinding struct {
	Claim, Proof, Reason string
	OK                   bool
}

type panelWork struct {
	ID          int
	Name, State string
	Running     bool
}

type panelQuestion struct {
	ID         int // 0: a yes-or-no question of osm's own, which takes the answer as a key
	Tool, Text string
	Choices    []panelChoice
}

type panelChoice struct{ Key, Label string }

// openPanel starts the panel's server.
func (c *chat) openPanel() error {
	p := &panel{c: c}
	files, err := fs.Sub(panelFiles, "panel")
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.Handle("GET /", http.FileServerFS(files))
	mux.HandleFunc("GET /events", p.events)
	mux.HandleFunc("GET /evidence", p.evidence)
	mux.HandleFunc("POST /do", p.do)
	inGraph := func(w http.ResponseWriter, r *http.Request) {
		if h := p.graph.Load(); h != nil {
			http.StripPrefix("/graph", *h).ServeHTTP(w, r)
			return
		}
		http.NotFound(w, r)
	}
	mux.HandleFunc("GET /graph/", inGraph)
	mux.HandleFunc("POST /graph/", inGraph)
	ctx, cancel := context.WithCancel(context.Background())
	url, over := make(chan string, 1), make(chan error, 1)
	go func() { over <- graph.Serve(ctx, mux, func(u string) { url <- u }) }()
	select {
	case p.url = <-url:
	case err := <-over:
		cancel()
		return err
	}
	p.close = func() { cancel(); <-over }
	c.panel = p
	c.shareScope()
	c.publish(false)
	return nil
}

func (c *chat) closePanel() {
	c.closeGraph()
	if c.panel != nil {
		c.panel.close()
		c.panel = nil
	}
}

// name: a chat is called by its first request, as in /resume; "osm" before there is one.
func (c *chat) name() string {
	for _, m := range c.msgs {
		if m.Role == "user" {
			return m.Content
		}
	}
	return cmp.Or(c.again.msg, "osm") // the first request is in c.msgs only once it is answered
}

// publish shows the terminal's tab and an open panel how things stand. Only the key loop calls it.
func (c *chat) publish(busy bool) {
	mark := "○ " // the tab shows whether osm works, asks or waits for the next request
	if c.answer != nil {
		mark = "◆ "
	} else if busy {
		mark = "● "
	}
	c.scr.Title(mark + c.name())
	if c.panel == nil {
		return
	}
	v := &panelView{Version: versionString(), Model: c.answering(), Mode: c.mode, Think: c.effort, Workspace: c.cfg.Open(), Workspaces: config.Workspaces(c.o.CfgPath),
		Mission: c.cfg.Focus(), Startup: c.cfg.Mission, Choosing: c.choosing,
		Scope: strings.Fields(strings.ReplaceAll(c.cfg.Scope, ",", " ")), Accounts: sortedKeys(c.cfg.Accounts), Rules: c.ruleLines()}
	if c.noGraph != nil {
		v.Target = cmp.Or(c.graphOf, "empty graph")
	}
	c.mu.Lock()
	v.Used, v.Window, v.In, v.Out = c.used, c.win, c.spent.in, c.spent.out
	if busy {
		v.Busy = cmp.Or(c.phase, "working")
		if c.step > 0 {
			v.Busy += fmt.Sprintf(", step %d", c.step)
		}
		if c.queued {
			v.Queued = c.line.Text()
		}
	}
	c.mu.Unlock()
	c.sideMu.Lock()
	v.Tasks, v.Files = slices.Clone(c.side.tasks), slices.Clone(c.side.files)
	for _, f := range c.side.found {
		v.Findings = append(v.Findings, panelFinding{f.Claim, f.ExecID, f.Reason, f.OK})
	}
	c.sideMu.Unlock()
	if c.eng != nil {
		v.state = c.eng.State
		for _, h := range c.eng.Helpers() {
			v.Helpers = append(v.Helpers, panelWork{h.ID, agentName(h), h.Status + " · " + agentStats(h), h.Status == "running" || h.Status == "waiting"})
		}
		for _, j := range c.eng.Tools.Jobs() {
			v.Jobs = append(v.Jobs, panelWork{j.ID, j.Command, jobState(j), j.Running})
		}
	}
	if c.answer != nil {
		v.Question = &panelQuestion{ID: c.askNo, Tool: c.askTool, Text: c.askText}
		for _, b := range c.choices() {
			label := map[rune]string{'y': "Allow", 'n': "Deny", 'a': "Allow everything from now on (mode yolo)"}[b.key]
			if b.key == 'a' && c.askTool == "request_as" {
				label = "Allow all such requests in this chat"
			}
			v.Question.Choices = append(v.Question.Choices, panelChoice{string(b.key), label})
		}
	}
	if v.Menu = c.menu != ""; v.Menu && c.menu != aMenu {
		v.Question = &panelQuestion{Text: c.menu, Choices: []panelChoice{{"y", "Yes"}, {"n", "No"}}}
	}
	c.panel.view.Store(v)
}

const aMenu = "menu"

// inMenu says that a menu, a form or a yes-or-no question takes the keys, until the func it returns is called.
func (c *chat) inMenu(what string) func() {
	before := c.menu
	c.menu = what
	c.publish(false)
	return func() { c.menu = before }
}

// press gives the key loop a key. false: the session is over, or it takes none.
func (c *chat) press(k term.Key) bool {
	for range 400 { // a full queue: it draws, or waits for a server
		c.kmu.Lock()
		if c.shut {
			c.kmu.Unlock()
			return false
		}
		select {
		case c.keys <- k:
			c.kmu.Unlock()
			return true
		default:
		}
		c.kmu.Unlock()
		time.Sleep(5 * time.Millisecond)
	}
	return false
}

// do takes what the user typed or clicked in the page.
func (p *panel) do(w http.ResponseWriter, r *http.Request) {
	var a struct {
		Keys    string // as a terminal sends them
		Run     string // a command line
		Put     string // text for the input line, in place of what is there. As one paste: letters would answer a question
		Start   string // a next step: its job, kind and name, with tabs between them
		Answer  string // y, n or a, to question Ask
		Ask     int
		Open    *int   // a line of the history
		Mission string // a card
		Always  bool   // with Mission: osm starts with it from now on
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err == nil {
		err = json.Unmarshal(b, &a)
	}
	var ks []term.Key
	switch {
	case err != nil:
	case a.Keys != "":
		var d term.Decoder
		ks = slices.DeleteFunc(d.Feed([]byte(a.Keys)), func(k term.Key) bool {
			return k.Code == term.LightBg || k.Code == term.FocusIn || k.Code == term.FocusOut || k.Code == term.CtrlG // the editor opens in the terminal
		})
	case strings.HasPrefix(a.Run, "/") && !strings.ContainsFunc(a.Run, unicode.IsControl):
		ks = []term.Key{{Code: term.Run, Text: a.Run}}
	case a.Put != "" && !strings.ContainsFunc(a.Put, unicode.IsControl):
		ks = []term.Key{{Code: term.CtrlU}, {Code: term.Paste, Text: a.Put}}
	case a.Start != "":
		ks = []term.Key{{Code: term.Start, Text: a.Start}}
	case len(a.Answer) == 1:
		ks = []term.Key{{Code: term.Answer, Rune: rune(a.Answer[0]), X: a.Ask}}
	case tools.MissionOf(a.Mission) != nil:
		if v := p.view.Load(); v.Choosing {
			ks = []term.Key{{Code: term.Mission, Text: a.Mission, X: map[bool]int{true: 1}[a.Always]}}
			break
		}
		a.Run = "/mission " + a.Mission + map[bool]string{true: " default"}[a.Always]
		ks = []term.Key{{Code: term.Run, Text: a.Run}}
	case a.Open != nil:
		ks = []term.Key{{Code: term.Open, X: *a.Open}}
	}
	if ks == nil {
		http.Error(w, "that is nothing osm knows", http.StatusBadRequest)
		return
	}
	click := a.Run != "" || a.Start != "" || a.Put != ""
	if v := p.view.Load(); click && v.Question != nil {
		http.Error(w, "osm asks something: answer that first", http.StatusConflict)
		return
	} else if a.Put != "" && v.Queued != "" {
		http.Error(w, v.Queued+" waits already: cancel it first", http.StatusConflict)
		return
	} else if click && v.Menu {
		http.Error(w, "osm waits for an answer in the console first (Esc leaves it)", http.StatusConflict)
		return
	}
	for _, k := range ks {
		if !p.c.press(k) {
			http.Error(w, "osm takes no input now", http.StatusServiceUnavailable)
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

// evidence gives the call that proved a finding, whole. It holds a target's words: as data, never as a page.
func (p *panel) evidence(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if v := p.view.Load(); v != nil && v.state != nil {
		for _, x := range v.state.Log() {
			if x.ID == id {
				w.Header().Set("Content-Type", "application/json")
				json.NewEncoder(w).Encode(map[string]string{"Tool": x.Tool, "Input": term.Clean(x.Input), "Out": term.Clean(x.Out)})
				return
			}
		}
	}
	http.NotFound(w, r)
}

// events tells a page what changes, from the whole picture on, until it is closed.
func (p *panel) events(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	out, sent := http.NewResponseController(w), map[string][]byte{}
	send := func(event string, v any) error { // what is new
		b, err := json.Marshal(v)
		if err != nil || bytes.Equal(b, sent[event]) {
			return err
		}
		sent[event] = b
		if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, b); err != nil {
			return err
		}
		return out.Flush()
	}
	type command struct{ Label, Detail, Example string }
	var all []command
	for _, it := range commands {
		all = append(all, command{it.Label, it.Detail, examples[it.Label]})
	}
	err := send("commands", all)
	if err == nil {
		err = send("missions", tools.Missions)
	}
	var shot term.Shot
	var seen *panelView
	var next nextSteps
	drop, begun := -1, time.Time{} // the page may hold an older stream's lines
	tick := time.NewTicker(40 * time.Millisecond)
	defer tick.Stop()
	for i := 0; err == nil; i++ {
		if now, changed := p.c.scr.Shot(shot); changed || drop < 0 {
			at, end := 0, 0
			for at < min(len(shot.Hist), len(now.Hist)) && shot.Hist[at] == now.Hist[at] {
				at++
			}
			for end < min(len(shot.Hist), len(now.Hist))-at && shot.Hist[len(shot.Hist)-1-end] == now.Hist[len(now.Hist)-1-end] {
				end++
			}
			if drop >= 0 {
				drop = len(shot.Hist) - at - end
			}
			delete(sent, "screen") // a change that repeats the last one is one too
			err = send("screen", map[string]any{"At": at, "Drop": drop, "Lines": now.Hist[at : len(now.Hist)-end], "Block": now.Block, "Row": now.Row, "Col": now.Col})
			shot, drop = now, 0
		}
		v := p.view.Load()
		if err == nil && v != seen {
			err, seen = send("state", v), v
		}
		p.mu.Lock()
		kind, name := p.kind, p.name
		p.mu.Unlock()
		if picked := next.kind != kind || next.name != name || next.target != v.Target; err == nil && (picked || time.Since(begun) > 3*time.Second) {
			begun = time.Now()
			err = send("next", next.of(p.c, v.Target, kind, name))
			if err == nil && !picked {
				err = send("targets", worked(p.c.o.Home))
			}
		}
		select {
		case <-r.Context().Done():
			return
		case <-tick.C:
		}
	}
}

// nextSteps reads the map from its file, as the graph does: the one in memory belongs to the job.
type nextSteps struct {
	target, kind, name string
	when               time.Time
	m                  *recon.Map
}

type nextStep struct{ Do, Task, Why string }

func (n *nextSteps) of(c *chat, target, kind, name string) map[string]any {
	n.kind, n.name = kind, name
	st, err := os.Stat(recon.Path(reconDir(c.o.Home), target))
	if n.target != target || err != nil {
		n.m, n.when = nil, time.Time{}
	}
	n.target = target
	if target != "" && err == nil && !st.ModTime().Equal(n.when) {
		if m, err := recon.Open(reconDir(c.o.Home), target); err == nil {
			n.m, n.when = m, st.ModTime()
		}
	}
	var steps []nextStep
	if n.m != nil {
		_, in := c.scopeNow()
		for _, t := range n.m.Next(kind, name, in, 6) {
			s := nextStep{t.Job + "\t" + t.Kind + "\t" + t.Name, "", t.Why}
			if t.Job == "lead" {
				s.Do, s.Task = fmt.Sprintf("lead\tlead\t%d", t.Lead), strings.TrimSpace(fmt.Sprintf("lead #%d: %s %s", t.Lead, t.Do, t.Name))
			} else if !plainAddress.MatchString(t.Name) {
				continue
			} else {
				s.Task = fmt.Sprintf(jobs[t.Job].task, t.Name)
			}
			steps = append(steps, s)
		}
	}
	return map[string]any{"On": name, "Steps": steps}
}

// runNow runs a command line from the panel while a job is on: at once if it can, else when the job is done.
func (c *chat) runNow(text string) {
	switch {
	case c.answer != nil:
		c.notice = "answer the question first, then " + text
	case c.answersNow(text):
		c.notice = ""
		c.echo(text)
		c.addHistory(text)
		c.command(text)
	case c.queued || strings.TrimSpace(c.line.Text()) != "":
		c.notice = text + " has to wait for the job, but the input line is in use: clear it and ask again"
	default:
		c.line.Set(text)
		c.queued, c.notice = true, ""
	}
}

// openAt opens or closes the tool view whose first line, or whose closing arrow, is this one of the history.
func (c *chat) openAt(line int) {
	c.vmu.Lock()
	hit := slices.IndexFunc(c.views, func(v toolView) bool { return line == v.start || v.more && line == v.start+v.span-1 })
	c.vmu.Unlock()
	if hit >= 0 {
		c.toggleView(hit)
	}
}
