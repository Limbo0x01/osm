package main

import (
	"cmp"
	"fmt"
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"osm/internal/config"
	"osm/internal/graph"
	"osm/internal/mcp"
	"osm/internal/term"
	"osm/internal/tools"
)

// platforms: who manages a bug bounty program. ref: what /scope import calls it, for those whose public programs osm can
// read. how: what the agent has to know there, beyond what playbook report-writing says.
var platforms = []struct{ name, ref, how string }{
	{selfManaged, "", "The company runs its program itself: the rules and the address for reports are on its security page or in /.well-known/security.txt. Nobody in between checks a report, so it has to explain itself."},
	{"HackerOne", "hackerone", ""},
	{"Bugcrowd", "bugcrowd", ""},
	{"Intigriti", "intigriti", ""},
	{"YesWeHack", "yeswehack", ""},
	{"Synack", "", "A vetted team with its own rules: its targets are tested through its own gateway only."},
	{"Immunefi", "", web3 + " Its own severity list counts, and a report needs a working proof of concept."},
	{"HackenProof", "", ""},
	{"Open Bug Bounty", "", "It takes only bugs that show without intrusive tests, such as XSS and open redirects: no SQL injection, no scans."},
	{"Cantina", "", web3},
	{"Sherlock", "", web3},
	{"Standoff 365", "", ""},
	{"Yogosha", "", ""},
	{"Inspectiv", "", ""},
	{"Zerocopter", "", ""},
	{"Bug Bounty Switzerland", "", ""},
	{"GObugfree", "", ""},
	{"Hackrate", "", ""},
	{"BugBase", "", ""},
}

const (
	selfManaged = "Self-managed"
	web3        = "Mostly smart contracts: playbook smart-contracts. Try exploits on a local fork, never on a live chain."
)

func commandsFor(focus string) []term.Item {
	m := tools.MissionOf(focus)
	if m == nil {
		return commands
	}
	return slices.DeleteFunc(slices.Clone(commands), func(it term.Item) bool { return slices.Contains(strings.Fields(m.Less), it.Label) })
}

func focusName(focus string) string {
	if m := tools.MissionOf(focus); m != nil {
		return m.Short
	}
	return ""
}

// ownFiles: the workspace's work is on files that the user brings, not on a target.
func ownFiles(focus string) bool {
	m := tools.MissionOf(focus)
	return m != nil && m.Local
}

// about: what the open workspace is for, and who manages its program.
func about(cfg *config.Config) string {
	s := focusName(cfg.Focus())
	if cfg.Focus() == tools.Bounty && cfg.Platform != "" {
		s += ", " + cfg.Platform
	}
	return s
}

// focusNote tells the agent what the workspace is for, and how such work is done.
func focusNote(cfg *config.Config) string {
	m := tools.MissionOf(cfg.Focus())
	if m == nil {
		return ""
	}
	note := "\n\nThis workspace is for " + m.Short + map[string]string{tools.CTF: " challenges"}[m.ID] + ": " + m.How
	if m.Lacks != "" {
		note += "\n- osm doesn't have: " + m.Lacks + " Say so when a task needs that, and never act as if you had it."
	}
	if m.ID == tools.Bounty && cfg.Platform != "" {
		note += "\n- Who manages the program: " + cfg.Platform + "."
		for _, p := range platforms {
			if p.name == cfg.Platform && p.how != "" {
				note += " " + p.how
			}
		}
	}
	return note
}

// servers: the user's MCP servers and osm's own for HackerOne, without those that a CTF, or work on the user's own files, has no use for.
func servers(cfg *config.Config) (map[string]mcp.Server, *mcp.Server) {
	theirs, h1 := tools.Servers(cfg.MCP)
	if cfg.Focus() == tools.CTF || ownFiles(cfg.Focus()) {
		delete(theirs, "programs")
		h1 = nil
	}
	return theirs, h1
}

func missionItems(now string) (items []term.Item) {
	for _, m := range tools.Missions {
		items = append(items, term.Item{Label: m.Name, Value: m.ID, Detail: m.About, Now: m.ID == now, Box: boxes[m.ID]})
	}
	return items
}

// chooseFocus asks for the mission: in the terminal, and as cards in the panel when that is open. false: the user left.
func (c *chat) chooseFocus() (string, bool) {
	l := &term.List{Title: "What are you working on?", Items: missionItems(c.cfg.Focus())}
	card := ""
	l.On = func(k term.Key) (handled, enter bool) {
		if k.Code != term.Mission {
			return false, false
		}
		if card = k.Text; k.X == 1 {
			c.save(func(f *config.Config) { f.Mission = card })
		}
		return true, true
	}
	c.choosing = true
	pick := c.pick(l)
	c.choosing = false
	if card != "" {
		return card, true
	}
	return value(pick), pick != nil
}

// firstWorkspace asks at the start of osm: for the mission, unless the user set one for every start, for where to work, and
// for the workspace. Esc goes one question back. false: the user left.
func (c *chat) firstWorkspace() bool {
	focus := c.cfg.Mission
	if m := tools.MissionOf(focus); m != nil {
		c.say(term.Dim, "mission "+m.Name+", as you set it. Esc: another one. /mission default off: osm asks again")
	} else {
		focus = ""
	}
	for ; ; focus = "" {
		ok := true
		if focus == "" {
			if focus, ok = c.chooseFocus(); !ok {
				return false
			}
		}
		mode := inTerminal
		if c.o.Modes {
			if mode = value(c.pick(&term.List{Title: "Where do you want to work?", Items: modes})); mode == "" {
				continue
			}
		}
		if mode == inBrowser && c.panel == nil {
			c.showPanel()
		}
		if !c.chooseIn(focus) {
			continue
		}
		if mode == inBrowser && c.panel != nil { // opening the workspace has cleared the screen
			c.say(term.Plain, "osm in your browser: "+c.panel.url)
		}
		if mode == inWindow {
			if c.graph(""); c.panel != nil && !c.panel.window {
				c.say(term.Yellow, "no window here: it needs agent/graph-view beside osm, and a screen. The address above shows the same graph in a browser")
			}
		}
		return true
	}
}

// showPanel opens osm in the browser, without a graph yet.
func (c *chat) showPanel() {
	if err := c.openPanel(); err != nil {
		c.say(term.Red, "the panel: "+err.Error())
		return
	}
	c.panel.cards = true
	c.say(term.Plain, "osm in your browser: "+c.panel.url)
	if t := graph.Tunnel(c.panel.url); t != "" {
		c.say(term.Yellow, "osm runs on a server: first run this on your own computer and leave it open\n  "+t)
	} else if err := openBrowser(c.panel.url); err != nil {
		c.say(term.Yellow, "open it yourself: "+err.Error())
	}
	c.say(term.Dim, "whoever has this address can do there what you can do here: keep it to yourself")
}

// mission changes what the open workspace is for, or with which mission osm starts.
func (c *chat) mission(arg string) {
	f := strings.Fields(strings.ToLower(arg))
	switch {
	case len(f) == 2 && f[0] == "default" && f[1] == "off":
		c.save(func(f *config.Config) { f.Mission = "" })
		c.say(term.Dim, "osm asks for the mission when it starts")
		return
	case len(f) > 0 && tools.MissionOf(f[0]) == nil || len(f) > 2 || len(f) == 2 && f[1] != "default":
		var ids []string
		for _, m := range tools.Missions {
			ids = append(ids, m.ID)
		}
		c.say(term.Red, "usage: /mission [NAME | NAME default | default off]. Names: "+strings.Join(ids, ", "))
		return
	case len(f) == 2:
		c.save(func(cfg *config.Config) { cfg.Mission = f[0] })
		c.say(term.Dim, "osm starts with "+focusName(f[0])+" from now on. /mission default off: it asks again")
	}
	switch focus := strings.Join(f[:min(len(f), 1)], ""); {
	case c.cfg.Open() == "" && focus == "":
		c.chooseWorkspace()
	case c.cfg.Open() == "":
		c.chooseIn(focus)
	case focus != "" && focus == c.cfg.Focus():
		c.say(term.Dim, "workspace "+c.cfg.Open()+" is for "+about(c.cfg)+" already")
	default:
		c.setup(focus)
	}
}

// choosePlatform asks who manages the program. false: the user left.
func (c *chat) choosePlatform() (string, bool) {
	var items []term.Item
	for _, p := range platforms {
		it := term.Item{Label: p.name, Value: p.name}
		if p.ref != "" {
			it.Detail = "osm can read a public program's scope"
		}
		items = append(items, it)
	}
	items = append(items, term.Item{Label: "Other"})
	for {
		pick := c.pick(&term.List{Title: "Who manages the program?", Note: "type to search", Items: items})
		if pick == nil || pick.Value != "" {
			return value(pick), pick != nil
		}
		if name, ok := c.ask("its name: ", false); ok && name != "" {
			return plain(name, 60), true
		}
	}
}

func value(it *term.Item) string {
	if it == nil {
		return ""
	}
	return it.Value
}

// setup changes what the open workspace is for ("": it asks), and who manages its program.
func (c *chat) setup(focus string) {
	name := c.cfg.Open()
	if name == "" {
		c.say(term.Red, "no workspace is open: /workspace new NAME")
		return
	}
	ok, platform := true, ""
	if focus == "" {
		focus, ok = c.chooseFocus()
	}
	if ok && focus == tools.Bounty {
		platform, ok = c.choosePlatform()
	}
	if !ok {
		c.say(term.Dim, "nothing changed")
		return
	}
	talked := len(c.msgs) > 0
	c.save(func(f *config.Config) { f.Kind, f.Platform = focus, platform })
	if err := c.openWorkspace(name); err != nil {
		c.say(term.Red, err.Error())
		return
	}
	if talked {
		c.say(term.Dim, "a new conversation. /resume goes on with the last one")
	}
	c.getReady()
}

// getReady follows a new workspace: the program's scope, then what the agent has for this kind of work.
func (c *chat) getReady() {
	for _, p := range platforms {
		if c.cfg.Focus() != tools.Bounty || p.name != c.cfg.Platform || p.ref == "" {
			continue
		}
		ref, ok := c.ask("the program's name or address at "+p.name+", to read its public scope (Enter: later): ", false)
		if !ok || ref == "" {
			break
		}
		if !strings.Contains(ref, "://") {
			ref = p.ref + ":" + ref
		}
		c.scopeImport(ref)
	}
	if c.cfg.Scope == config.Default().Scope && !ownFiles(c.cfg.Focus()) {
		hint := "/scope *.acme.com acme.com says what else"
		if c.cfg.Focus() == tools.CTF {
			hint = "/scope chal.event.com says where the challenges run"
		}
		c.say(term.Dim, "It may touch only this machine so far: "+hint)
	}
	c.equip()
}

// equip shows what is ready for the workspace's kind of work, and adds the MCP servers that go with it after a yes.
func (c *chat) equip() {
	m, all := tools.MissionOf(c.cfg.Focus()), len(tools.Skills(c.extra.Skills))
	c.say(term.Bold, "Ready for "+about(c.cfg))
	if all == 0 {
		c.say(term.Yellow, "  playbooks    none: agent/setup.sh installs them")
	} else {
		c.say(term.Plain, fmt.Sprintf("  playbooks    %d for this, of %d", len(c.extra.Offered()), all))
	}
	var miss, gets []string
	if m.ID != tools.CTF && !m.Local {
		if miss = missing(false); len(miss) > 0 {
			gets = append(gets, "/install-tools all")
		}
	}
	if m.Kits != "" {
		kinds := strings.TrimPrefix(m.Kits, "all")
		_, small, big, _ := ctfPlan(c.o.Home, kinds)
		more := slices.DeleteFunc(append(small, big...), func(n string) bool { return slices.Contains(miss, n) })
		if len(more) > 0 {
			miss, gets = append(miss, more...), append(gets, strings.TrimSpace("/ctf-tools "+kinds))
		}
	}
	get := strings.Join(gets, " and ")
	if len(miss) == 0 {
		c.say(term.Plain, "  programs     all here")
	} else {
		c.say(term.Yellow, fmt.Sprintf("  programs     %d missing: %s installs them (%s)", len(miss), get, term.Cut(strings.Join(miss, ", "), 60)))
	}
	var have, add, hints []string
	for _, n := range m.MCP {
		s := presets[n].server()
		switch key := presets[n].key; {
		case hasKey(c.cfg.MCP, n):
			have = append(have, n)
		case s.URL != "" && !answers(s.URL):
			hints = append(hints, n+" isn't running here. Once it is: /mcp add "+n)
		case key != "" && os.Getenv(key) == "":
			hints = append(hints, n+" needs a key: export "+key+"=..., start osm again, then /mcp add "+n)
		case len(s.Command) > 0 && !onPath(s.Command[0]):
			hints = append(hints, n+" needs "+s.Command[0]+" (Node.js), then /mcp add "+n)
		default:
			add = append(add, n)
			hints = append(hints, n+": "+presets[n].note)
		}
	}
	if c.extra.HackerOne != nil {
		have = append(have, "hackerone")
	}
	c.say(term.Plain, "  MCP servers  "+cmp.Or(strings.Join(have, ", "), "none yet"))
	for _, h := range hints {
		c.say(term.Dim, "               "+h)
	}
	if m.Lacks != "" {
		c.say(term.Yellow, "  not in osm   "+m.Lacks)
	}
	if len(add) == 0 {
		return
	}
	if yes, _ := c.ask("add the MCP servers "+strings.Join(add, ", ")+"? They start when a job needs them, outside the sandbox, as you. type yes: ", false); yes != "yes" {
		c.say(term.Dim, "not added. Later: /mcp add NAME")
		return
	}
	for _, n := range add {
		c.addServer(n, presets[n].server())
	}
}

// addServer saves an MCP server, for this session and the next ones.
func (c *chat) addServer(name string, s mcp.Server) {
	c.extra.AddServer(name, s)
	c.save(func(f *config.Config) {
		if f.MCP == nil {
			f.MCP = map[string]mcp.Server{}
		}
		f.MCP[name] = s
	})
	c.say(term.Dim, "saved "+name+": the agent loads its tools when a job needs them")
}

func hasKey[V any](m map[string]V, k string) bool { _, ok := m[k]; return ok }

func onPath(program string) bool { _, err := exec.LookPath(program); return err == nil }

// answers: something listens at a server's address.
func answers(url string) bool {
	_, host, _ := strings.Cut(url, "://")
	host, _, _ = strings.Cut(host, "/")
	conn, err := net.DialTimeout("tcp", host, 300*time.Millisecond)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}
