package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"osm/internal/config"
	"osm/internal/graph"
	"osm/internal/recon"
	"osm/internal/scope"
	"osm/internal/term"
	"osm/internal/tools"
)

// /recon and osm -recon: open a target's investigation (internal/recon) and let the agent work on it. Asking for recon
// in plain words does the same (tools.Offer).

// An investigation is many small lookups.
const (
	reconSteps = 40
	reconCalls = 120
	jobCalls   = 60 // any other job in the chat
)

func reconDir(home string) string { return filepath.Join(home, ".osm", "recon") }

func reconTask(target, desc string) string {
	t := "Do recon on " + target + ": find what belongs to it, how you know, and what deserves a closer look."
	if desc = strings.TrimSpace(desc); desc != "" {
		t += " " + desc
	}
	return t
}

func (c *chat) recon(arg string) {
	if arg == "" {
		if c.extra.Recon == nil {
			c.say(term.Dim, "no investigation is open. /recon acme.test starts one, or goes on with an earlier one")
			return
		}
		c.say(term.Plain, term.Clean(c.extra.Recon.View(6000)))
		c.say(term.Dim, "all of it: "+strings.TrimSuffix(c.extra.Recon.File(), ".json")+".md\n/recon "+term.Clean(c.extra.Recon.Target)+" goes on with it")
		return
	}
	target, desc := arg, ""
	if q, rest, ok := strings.Cut(strings.TrimPrefix(arg, `"`), `"`); ok && strings.HasPrefix(arg, `"`) { // "Acme Corp" and wishes
		target, desc = q, rest
	} else if f := strings.Fields(arg); strings.Contains(f[0], ".") || strings.HasPrefix(strings.ToUpper(f[0]), "AS") && len(f) > 1 && strings.Trim(f[0][2:], "0123456789") == "" {
		target, desc = f[0], strings.TrimPrefix(arg, f[0])
	}
	if err := c.extra.OpenRecon(target); err != nil {
		c.say(term.Red, err.Error())
		return
	}
	c.show(target)
	if ms := missing(true); len(ms) > 0 {
		c.say(term.Yellow, "recon finds less without "+strings.Join(ms, ", ")+": /install-tools installs them")
	}
	c.job(reconTask(target, desc))
}

var bareRun = regexp.MustCompile(`(?i)^\s*(run|start|go|begin|hunt|scan)( it)?\s*[.!]*\s*$`)

// runWhat: a conversation that opens with just "run" names no target, so the job would have no network and the model would
// take the folder for it. With a target in the scope, recon on it goes on the input line instead: Enter starts it.
func (c *chat) runWhat(text string) bool {
	if c.msgs != nil || c.line.Text() != "" || !bareRun.MatchString(text) {
		return false
	}
	if c.cfg.Focus() == tools.CTF {
		c.say(term.Yellow, "run what? Enter starts on the challenge in this folder. Or /ctf URL, or say what to do")
		c.line.Set("/ctf")
		return true
	}
	target := c.scopeTarget()
	if target == "" || ownFiles(c.cfg.Focus()) {
		return false
	}
	c.say(term.Yellow, "run what? Enter starts recon on "+term.Clean(target)+". Or /fast-hunt DOMAIN for a quick hunt, or say what to do")
	c.line.Set("/recon " + target)
	return true
}

const openNow = ", open now: Enter closes it"

// worked lists the saved recon maps, the one worked on last first.
func worked(home string) (items []term.Item) {
	files, _ := filepath.Glob(filepath.Join(reconDir(home), "*.json"))
	when := map[string]time.Time{}
	for _, f := range files {
		var m struct {
			Target string     `json:"target"`
			Assets []struct{} `json:"assets"`
		}
		st, err := os.Stat(f)
		b, err2 := os.ReadFile(f)
		if err != nil || err2 != nil || json.Unmarshal(b, &m) != nil || m.Target == "" {
			continue
		}
		when[m.Target] = st.ModTime()
		items = append(items, term.Item{Label: term.Cut(term.Clean(m.Target), 60), Detail: fmt.Sprintf("%d found, last worked on %s", len(m.Assets), st.ModTime().Format("2006-01-02 15:04")), Value: m.Target})
	}
	slices.SortFunc(items, func(a, b term.Item) int { return when[b.Value].Compare(when[a.Value]) })
	return items
}

// investigations lists what /graph can show: the saved recon maps and the test graph.
func (c *chat) investigations() []term.Item {
	items := append(worked(c.o.Home), term.Item{Label: graph.Test, Detail: "a made-up graph of 1 million nodes and 5 million edges, to see how fast this computer draws", Value: graph.Test})
	for i := range items {
		if it := &items[i]; c.noGraph != nil && strings.EqualFold(it.Value, c.graphOf) {
			it.Now, it.Detail = true, it.Detail+openNow
		}
	}
	return items
}

// graph opens the panel in the browser, with the graph of a target's map in it (without a target: of the one worked on, or an
// empty one that a map can be imported into), or shows another map in the open panel. Asked for what is open already, it closes the panel.
func (c *chat) graph(target string) {
	cards := c.panel != nil && c.panel.cards // it opened for Browser Mode: no graph was asked for yet
	if c.panel != nil && !cards && (target == "" || c.noGraph != nil && strings.EqualFold(target, c.graphOf)) {
		c.closePanel()
		c.say(term.Dim, "the panel is closed")
		return
	}
	c.closeGraph()
	named := target != ""
	if t := c.worksOn.Load(); !named && c.steer && t != nil { // the map itself is the job's now
		target = *t
	} else if !named && !c.steer && c.extra.Recon != nil {
		target = c.extra.Recon.Target
	}
	if target == "" {
		target = c.scopeTarget()
	}
	first := c.panel == nil || cards
	if c.panel == nil {
		if err := c.openPanel(); err != nil {
			c.say(term.Red, "the panel: "+err.Error())
			return
		}
	}
	p := c.panel
	p.cards = false
	if !c.openGraph(target, first || p.window) && first && named { // without a map it is a panel still
		c.closePanel()
		return
	}
	if !first {
		return
	}
	c.say(term.Plain, "osm in your browser: open "+p.url)
	if t := graph.Tunnel(p.url); t != "" {
		c.say(term.Yellow, "osm runs on a server: first run this on your own computer and leave it open\n  "+t)
	}
	c.say(term.Dim, "whoever has this address can do there what you can do here: keep it to yourself. /graph closes it")
}

// scopeTarget is whose map to show when nobody named one: of what the scope names, the one worked on last, else the first,
// which gets a map. The map that was imported into this workspace goes first, unless the scope is about something else.
// "" when the scope is only this machine and nothing was imported.
func (c *chat) scopeTarget() string {
	in := recon.OfScope(c.cfg.Scope)
	if t := c.cfg.Map; t != "" {
		if _, err := os.Stat(recon.Path(reconDir(c.o.Home), t)); err == nil {
			m, err := recon.Open(reconDir(c.o.Home), t)
			if len(in) == 0 || err == nil && slices.ContainsFunc(in, func(a *recon.Asset) bool { return m.Known(a.Name) || m.Known(recon.Apex(a.Name)) }) {
				return t
			}
		}
	}
	if len(in) == 0 {
		return ""
	}
	for _, it := range worked(c.o.Home) {
		if slices.ContainsFunc(in, func(a *recon.Asset) bool { return strings.EqualFold(a.Name, it.Value) }) {
			return it.Value
		}
	}
	if _, err := recon.Open(reconDir(c.o.Home), in[0].Name); err != nil {
		return ""
	}
	return in[0].Name
}

// show puts target's graph in the open panel, unless it is there. "": what the scope names, when the graph there is of
// something outside it.
func (c *chat) show(target string) {
	if c.panel == nil || c.panel.cards || c.noGraph != nil && strings.EqualFold(c.graphOf, graph.Test) {
		return
	}
	if target == "" {
		if sc, err := scope.Parse(c.cfg.Scope); err != nil || c.noGraph != nil && inScope(sc, "", c.graphOf) {
			return
		}
		target = c.scopeTarget()
	}
	if c.noGraph != nil && (target == "" || strings.EqualFold(target, c.graphOf)) {
		return
	}
	c.closeGraph()
	c.openGraph(target, c.panel.window)
}

// took: the empty graph took in target's map. It is this workspace's from now on.
func (c *chat) took(target string) {
	c.save(func(cfg *config.Config) { cfg.Map = target })
	if c.panel == nil || c.noGraph == nil || c.graphOf != "" {
		return
	}
	c.closeGraph()
	if c.openGraph(target, c.panel.window) && len(recon.OfScope(c.cfg.Scope)) == 0 {
		var add []string
		if m, err := recon.Open(reconDir(c.o.Home), target); err == nil {
			for _, a := range m.Assets {
				if a.Own == recon.Seed && a.Kind == "domain" {
					add = append(add, a.Name, "*."+a.Name)
				} else if a.Own == recon.Seed && a.Kind == "ip" {
					add = append(add, a.Name)
				}
			}
		}
		c.say(term.Yellow, "the scope is still only this machine: /scope names what the agent may touch, e.g. /scope "+strings.Join(add[:min(len(add), 20)], " "))
	}
}

// openGraph opens the graph of a target's map in the panel, and with window in one of its own.
func (c *chat) openGraph(target string, window bool) bool {
	test := strings.EqualFold(target, graph.Test)
	if test {
		c.say(term.Dim, "making the test graph: some seconds, and about 600 MB of memory until you close it ...")
	}
	c.shareScope()
	p := c.panel
	g, err := graph.Open(reconDir(c.o.Home), target, graph.Chat{Scope: c.scopeNow, Do: c.wish, Picked: p.pick, Took: func(t string) { c.wish("import", "", t) }}, window)
	if err != nil {
		c.say(term.Red, err.Error())
		return false
	}
	h := g.Handler()
	p.graph.Store(&h)
	p.window, c.noGraph, c.graphOf = g.Window, g.Close, target
	if target == "" {
		c.say(term.Plain, "the graph is empty: Import, at its top right, takes in a map that another osm exported, or a file of Burp. Or name a target: /scope, or /recon")
		return true
	}
	if !test && !c.steer && (c.extra.Recon == nil || c.extra.Recon == c.viewed) { // so that what the agent does from now on shows up there
		if c.extra.OpenRecon(target) == nil {
			c.viewed = c.extra.Recon
		}
	}
	c.say(term.Plain, "the graph of "+term.Clean(target)+" is open"+map[bool]string{true: " in its own window too"}[g.Window])
	c.say(term.Dim, "drag a node to move it, or the picture beside it; the wheel zooms, a click shows a node's links. A right click copies its name (another one in osm pastes it) and has a menu: jobs for the agent, such as curl it, find its pages or scan its ports, which go on the input line; find JavaScript and endpoints, which starts at once; and focus, hide, delete. A double click opens a node alone in a new tab. / finds nodes by name; 1 to 4 show only findings, live hosts, what is in scope, or what is new; W colors hosts by the work done on them. F shows everything, M turns animation off for a slow computer, G gives it the look of a 16-bit game")
	if test {
		c.say(term.Plain, "zoom and drag, and watch the last number at the bottom right: how long a picture takes. Under 16 ms is smooth")
	}
	return true
}

// shareScope gives the scope, as it is now, to the graph's own goroutine.
func (c *chat) shareScope() {
	if sc, err := scope.Parse(c.cfg.Scope); err == nil {
		c.shared.Store(&sc)
	}
}

func (c *chat) scopeNow() (string, func(string) bool) {
	sc := c.shared.Load()
	if sc == nil {
		return "", nil
	}
	return sc.String(), func(target string) bool { return inScope(*sc, "", target) }
}

func inScope(sc scope.Scope, kind, name string) bool {
	if a, err := netip.ParseAddr(name); err == nil && a.Is6() {
		name = "[" + name + "]"
	}
	if kind != "url" {
		name = "https://" + name
	}
	return sc.CheckURL(name) == nil
}

// wish: the user chose a job on the graph. It goes to the key loop, like what they type.
func (c *chat) wish(job, kind, name string) {
	c.press(term.Key{Code: term.Wish, Text: job + "\t" + kind + "\t" + name})
}

// pick: the user clicked a node in the graph, or none.
func (p *panel) pick(kind, name string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.kind, p.name = kind, name
}

// A node's name comes from the target: only what can be nothing but an address goes on the input line.
var plainAddress = regexp.MustCompile(`^[A-Za-z0-9_\[][A-Za-z0-9._~:/%@+=,?&\[\]-]{0,300}$`)

// jobs has the words for each of kJobs in dashboard/engine/src/scene.hpp. quiet: the target sees nothing of it.
var jobs = map[string]struct {
	task  string
	quiet bool
}{
	"test":     {"test %s", false},
	"curl":     {"curl %s and show me the status, the headers and what it is", false},
	"pages":    {"find the pages, endpoints and parameters of %s: crawl it, and read robots.txt and sitemap.xml", false},
	"scripts":  {"find the JavaScript files of %s, read them all, and list the endpoints, parameters and secrets in them, the important ones first. start with http_request on its pages: osm reads their scripts and lists the API addresses", false},
	"access":   {"test access control on %s: without a login, and as each test account", false},
	"nuclei":   {"scan %s with nuclei and confirm what it reports", false},
	"ports":    {"scan the ports of %s with recon_ports", false},
	"runs":     {"what software and version runs on %s, and which known CVEs fit it? confirm before you claim one", false},
	"takeover": {"check %s for a subdomain takeover: its CNAME, and whether what it points to is unclaimed. claim nothing yourself", false},
	"prove":    {"prove the finding on %s again, as recon_map remembers it", false},
	"report":   {"write a bug bounty report of what is proven on %s, from recon_map: steps to reproduce, impact, fix. send no requests", true},
	"names":    {"find subdomains of %s from public sources only", true},
	"shared":   {"what shares an address or certificate with %s? ask recon_map, send no requests", true},
	"known":    {"what do we know about %s? ask recon_map, send no requests", true},
}

// atOnce: a job that only reads. It starts without Enter, on what is in the scope.
const atOnce = "scripts"

// leadTask: a lead of the map, by its number: the words about it may be a target's.
func leadTask(id, target string) string {
	return "work on lead #" + id + " of " + target + " until it is settled: recon_map has it"
}

// wished puts the task on the input line, where the user reads it and starts it with Enter, or doesn't. start: it is atOnce,
// or the user clicked on the task itself, in the panel (term.Start).
func (c *chat) wished(k term.Key) (start bool) {
	job, rest, _ := strings.Cut(k.Text, "\t")
	kind, name, _ := strings.Cut(rest, "\t")
	if job == "import" {
		c.took(name)
		return false
	}
	do, known := jobs[job]
	if _, err := strconv.Atoi(name); job == "lead" && k.Code == term.Start && err == nil && c.noGraph != nil {
		do.task, do.quiet, known = leadTask("%s", strings.ReplaceAll(c.graphOf, "%", "%%")), true, true // its calls are checked one by one
	}
	sc, err := scope.Parse(c.cfg.Scope)
	switch now := strings.TrimSpace(c.line.Text()); {
	case !known || !plainAddress.MatchString(name):
		c.notice = "that node's name is no plain address: type the task yourself"
	case !do.quiet && (err != nil || !inScope(sc, kind, name)):
		c.notice = name + " is not in the scope: /scope changes it"
	case c.answer != nil || c.queued || now != "" && now != c.wishedFor:
		c.notice = "the graph has a job on " + name + ", but the input line is in use: clear it and ask again"
	default:
		if strings.ContainsAny(name, "?&") { // a shell must not take it apart
			name = "'" + name + "'"
		}
		c.wishedFor = fmt.Sprintf(do.task, name)
		c.line.Set(c.wishedFor)
		c.notice = "from the graph: Enter starts it, Ctrl-U clears it"
		return job == atOnce || k.Code == term.Start
	}
	return false
}

// shareTarget notes whose map the job works on, for a /graph during it. Only the job calls it, or the key loop before one.
func (c *chat) shareTarget() {
	if m := c.extra.Recon; m != nil {
		c.worksOn.Store(&m.Target)
	} else {
		c.worksOn.Store(nil)
	}
}

// tellGraph shows on an open graph what a call works on, while it runs.
func (c *chat) tellGraph(name, args string) func(tools.Result) {
	c.shareTarget()
	end := c.atWork.Begin(c.extra.Recon, name, args)
	return func(r tools.Result) { end(r.Out) }
}

func (c *chat) closeGraph() {
	if c.noGraph != nil {
		c.noGraph()
		c.noGraph = nil
		c.panel.graph.Store(nil)
		c.panel.pick("", "")
	}
}
