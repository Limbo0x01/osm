package main

import (
	"context"
	"path/filepath"
	"strings"

	"osm/internal/evidence"
	"osm/internal/graph"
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

// graph opens the graph of a target's map (without one: of the open investigation), or closes the one that is open.
func (c *chat) graph(target string) {
	if c.noGraph != nil {
		c.closeGraph()
		if target == "" {
			c.say(term.Dim, "the graph is closed")
			return
		}
	}
	if target == "" && c.extra.Recon != nil {
		target = c.extra.Recon.Target
	}
	if target == "" {
		c.say(term.Dim, "whose graph? /graph acme.test")
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	url, over, window := make(chan string, 1), make(chan error, 1), false
	go func() {
		over <- graph.Show(ctx, reconDir(c.o.Home), target, func(u string, w bool) { window = w; url <- u })
	}()
	select {
	case u := <-url:
		c.noGraph = func() { cancel(); <-over }
		if c.extra.Recon == nil { // so that what the agent does from now on shows up there
			c.extra.OpenRecon(target)
		}
		if window {
			c.say(term.Plain, "the graph of "+term.Clean(target)+" is open in its own window. In a browser: "+u)
		} else {
			c.say(term.Plain, "the graph of "+term.Clean(target)+": "+u)
			if t := graph.Tunnel(u); t != "" {
				c.say(term.Yellow, "osm runs on a server: first run this on your own computer and leave it open\n  "+t)
			}
		}
		c.say(term.Dim, "drag moves, the wheel zooms, a click shows a node's links, a right click copies its name (another one in osm pastes it), F shows everything. /graph closes it")
	case err := <-over:
		cancel()
		c.say(term.Red, err.Error())
	}
}

// tellGraph shows on an open graph what a call works on, while it runs, and what it proved.
func (c *chat) tellGraph(name, args string) func(tools.Result) {
	end := c.atWork.Begin(c.extra.Recon, name, args)
	return func(r tools.Result) {
		proven := map[string]string{}
		for _, v := range append([]*evidence.Verdict{r.Verdict}, r.Also...) {
			if v != nil && v.OK {
				proven[v.Claim] = v.Reason
			}
		}
		end(r.Out, proven)
	}
}

func (c *chat) closeGraph() {
	if c.noGraph != nil {
		c.noGraph()
		c.noGraph = nil
	}
}
