package main

import (
	"slices"
	"strings"

	"osm/internal/config"
	"osm/internal/recon"
	"osm/internal/scope"
	"osm/internal/term"
	"osm/internal/tools"
)

// holdsKeys: commands whose earlier lines can hold a password, a key or a token. They are never shown again.
var holdsKeys = []string{"/accounts", "/rules", "/connect", "/mcp"}

// earlier lists what can follow a command, from the work so far: the targets for a hunt, the workspaces, and what was typed
// after this command before, the latest first.
func (c *chat) earlier(cmd string) (items []term.Item) {
	add := func(more ...term.Item) {
		for _, it := range more {
			if !slices.ContainsFunc(items, func(o term.Item) bool { return strings.EqualFold(o.Value, it.Value) }) {
				items = append(items, it)
			}
		}
	}
	switch cmd {
	case "/graph":
		return c.investigations()
	case "/mission":
		for _, m := range tools.Missions {
			add(term.Item{Label: m.ID, Value: m.ID, Detail: m.Name})
		}
		return items
	case "/workspace":
		for _, n := range config.Workspaces(c.o.CfgPath) {
			add(term.Item{Label: n, Value: n, Detail: map[bool]string{true: "open now"}[n == c.cfg.Open()]})
		}
		return items
	case "/fast-hunt", "/recon":
		sc, err := scope.Parse(c.cfg.Scope)
		done := worked(c.o.Home)
		for _, h := range scopeDomains(c.cfg.Scope) {
			it := term.Item{Label: h, Value: h, Detail: "in the scope"}
			if i := slices.IndexFunc(done, func(o term.Item) bool { return strings.EqualFold(o.Value, h) }); i >= 0 {
				it = done[i]
			}
			add(it)
		}
		for _, it := range done {
			if strings.Contains(it.Value, " ") { // a company: /recon "Acme Corp"
				it.Value = `"` + it.Value + `"`
			}
			if cmd == "/fast-hunt" {
				if !strings.Contains(it.Value, ".") || strings.Contains(it.Value, " ") {
					continue
				}
				if err != nil || !inScope(sc, "", it.Value) {
					it.Detail = "outside the scope; " + it.Detail
				}
			}
			add(it)
		}
	}
	if slices.Contains(holdsKeys, cmd) {
		return items
	}
	for i := len(c.line.History) - 1; i >= 0; i-- {
		name, arg, _ := strings.Cut(c.line.History[i], " ")
		if arg = strings.TrimSpace(arg); arg == "" || strings.Contains(arg, "\n") || name != cmd && aliases[name] != cmd {
			continue
		}
		add(term.Item{Label: term.Clean(arg), Value: arg, Detail: "typed before"})
	}
	return items
}

// scopeDomains: the domains a scope names, *.acme.test as acme.test.
func scopeDomains(list string) (out []string) {
	for _, a := range recon.OfScope(list) {
		if a.Kind == "domain" || a.Kind == "host" {
			out = append(out, a.Name)
		}
	}
	return out
}
