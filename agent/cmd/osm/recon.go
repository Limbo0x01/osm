package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"osm/internal/graph"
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
		c.say(term.Dim, "all of it: "+strings.TrimSuffix(c.extra.Recon.File(), ".json")+".md")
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
	if ms := missing(true); len(ms) > 0 {
		c.say(term.Yellow, "recon finds less without "+strings.Join(ms, ", ")+": /install-tools installs them")
	}
	c.job(reconTask(target, desc))
}

const openNow = ", open now: Enter closes it"

// investigations lists the saved recon maps, the one worked on last first, and the test graph.
func (c *chat) investigations() (items []term.Item) {
	files, _ := filepath.Glob(filepath.Join(reconDir(c.o.Home), "*.json"))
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
		it := term.Item{Label: term.Cut(term.Clean(m.Target), 60), Detail: fmt.Sprintf("%d found, last worked on %s", len(m.Assets), st.ModTime().Format("2006-01-02 15:04")), Value: m.Target}
		if c.noGraph != nil && strings.EqualFold(m.Target, c.graphOf) {
			it.Now, it.Detail = true, it.Detail+openNow
		}
		items = append(items, it)
	}
	slices.SortFunc(items, func(a, b term.Item) int { return when[b.Value].Compare(when[a.Value]) })
	it := term.Item{Label: graph.Test, Detail: "a made-up graph of 1 million nodes and 5 million edges, to see how fast this computer draws", Value: graph.Test}
	if it.Now = c.noGraph != nil && strings.EqualFold(it.Value, c.graphOf); it.Now {
		it.Detail += openNow
	}
	return append(items, it)
}

// graph opens the graph of a target's map (without one: of one picked from a list), or closes the one that
// is open.
func (c *chat) graph(target string) {
	if c.noGraph != nil {
		c.closeGraph()
		if target == "" || strings.EqualFold(target, c.graphOf) {
			c.say(term.Dim, "the graph is closed")
			return
		}
	}
	if target == "" {
		pick := c.pick(&term.List{Title: "Show the graph of", Items: c.investigations()})
		if pick == nil {
			return
		}
		target = pick.Value
	}
	test := strings.EqualFold(target, graph.Test)
	if test {
		c.say(term.Dim, "making the test graph: some seconds, and about 600 MB of memory until you close it ...")
	}
	c.shareScope()
	ctx, cancel := context.WithCancel(context.Background())
	url, over, window := make(chan string, 1), make(chan error, 1), false
	go func() {
		over <- graph.Show(ctx, reconDir(c.o.Home), target, graph.Chat{Scope: c.scopeNow, Do: c.wish}, func(u string, w bool) { window = w; url <- u })
	}()
	select {
	case u := <-url:
		c.noGraph, c.graphOf = func() { cancel(); <-over }, target
		if !test && (c.extra.Recon == nil || c.extra.Recon == c.viewed) { // so that what the agent does from now on shows up there
			if c.extra.OpenRecon(target) == nil {
				c.viewed = c.extra.Recon
			}
		}
		if window {
			c.say(term.Plain, "the graph of "+term.Clean(target)+" is open in its own window. In a browser: "+u)
		} else {
			c.say(term.Plain, "the graph of "+term.Clean(target)+": "+u)
			if t := graph.Tunnel(u); t != "" {
				c.say(term.Yellow, "osm runs on a server: first run this on your own computer and leave it open\n  "+t)
			}
		}
		c.say(term.Dim, "drag a node to move it, or the picture beside it; the wheel zooms, a click shows a node's links. A right click copies its name (another one in osm pastes it) and has a menu: jobs for the agent, such as curl it, find its pages or scan its ports, which go on the input line; find JavaScript and endpoints, which starts at once; and focus, hide, delete. A double click opens a node alone in a new tab. / finds nodes by name; 1 to 4 show only findings, live hosts, what is in scope, or what is new; W colors hosts by the work done on them. F shows everything, M turns animation off for a slow computer, G gives it the look of a 16-bit game. /graph closes it")
		if test {
			c.say(term.Plain, "zoom and drag, and watch the last number at the bottom right: how long a picture takes. Under 16 ms is smooth")
		}
	case err := <-over:
		cancel()
		c.say(term.Red, err.Error())
	}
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
	c.kmu.Lock()
	defer c.kmu.Unlock()
	if !c.shut {
		select { // never block
		case c.keys <- term.Key{Code: term.Wish, Text: job + "\t" + kind + "\t" + name}:
		default:
		}
	}
}

// A node's name comes from the target: only what can be nothing but an address goes on the input line.
var plainAddress = regexp.MustCompile(`^[A-Za-z0-9_\[][A-Za-z0-9._~:/%@+=,?&\[\]-]{0,300}$`)

// jobs has the words for each of kJobs in dashbaord/engine/src/scene.hpp. quiet: the target sees nothing of it.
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

// wished puts the task on the input line, where the user reads it and starts it with Enter, or doesn't. start: it is atOnce.
func (c *chat) wished(text string) (start bool) {
	job, rest, _ := strings.Cut(text, "\t")
	kind, name, _ := strings.Cut(rest, "\t")
	do, known := jobs[job]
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
		return job == atOnce
	}
	return false
}

// tellGraph shows on an open graph what a call works on, while it runs.
func (c *chat) tellGraph(name, args string) func(tools.Result) {
	end := c.atWork.Begin(c.extra.Recon, name, args)
	return func(r tools.Result) { end(r.Out) }
}

func (c *chat) closeGraph() {
	if c.noGraph != nil {
		c.noGraph()
		c.noGraph = nil
	}
}
