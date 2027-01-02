package main

import (
	"cmp"
	"fmt"
	"maps"
	"os"
	"osm/internal/config"
	"osm/internal/term"
	"osm/internal/tools"
	"path/filepath"
	"slices"
	"strings"
)

// workspace lists the workspaces to switch, or makes, shows, opens or deletes one.
func (c *chat) workspace(arg string) {
	verb, name, _ := strings.Cut(arg, " ")
	name = workspaceName(name)
	switch {
	case arg == "":
		c.chooseWorkspace()
	case verb == "new":
		c.newWorkspace(name, "")
	case arg == "setup":
		c.setup("")
	case verb == "show" && name == "":
		c.say(term.Bold, "workspace "+shownWorkspace(c.cfg))
		c.say(term.Plain, "  for: "+cmp.Or(about(c.cfg), "anything"))
		c.say(term.Plain, "  scope: "+c.cfg.Scope)
		c.rules("")
		c.accounts("")
		c.memory("")
	case verb == "delete" && name != "":
		c.deleteWorkspace(name)
	case name == "":
		if err := c.openWorkspace(verb); err != nil {
			c.say(term.Red, err.Error())
		}
	default:
		c.say(term.Red, "usage: /workspace [NAME | new NAME | setup | show | delete NAME]")
	}
}

// workspaceName: people type "Skin Club".
func workspaceName(s string) string { return strings.Join(strings.Fields(s), "-") }

func shownWorkspace(cfg *config.Config) string {
	if cfg.Open() == "" {
		return "none (/workspace new NAME)"
	}
	return cfg.Open()
}

// chooseWorkspace asks what to work on, then which of its workspaces to open. false: the user left.
func (c *chat) chooseWorkspace() bool {
	for {
		focus, ok := c.chooseFocus()
		if !ok {
			return false
		}
		if c.chooseIn(focus) {
			return true
		}
	}
}

// chooseIn asks which workspace of a kind to open; with none yet, for the name of its first. false: the user went back.
func (c *chat) chooseIn(focus string) bool {
	for {
		var items []term.Item
		for _, n := range config.Workspaces(c.o.CfgPath) {
			it := term.Item{Label: n, Value: n, Detail: "can't be read", Now: n == c.cfg.Open()}
			if cfg, err := config.LoadIn(c.o.CfgPath, n); err == nil {
				if cfg.Focus() != focus {
					continue
				}
				it.Detail = "scope " + term.Cut(cfg.Scope, 60)
				if cfg.Platform != "" {
					it.Detail = cfg.Platform + " · " + it.Detail
				}
			}
			items = append(items, it)
		}
		if len(items) == 0 {
			return c.newWorkspace("", focus)
		}
		items = append(items, term.Item{Label: "+ new workspace"})
		pick := c.pick(&term.List{Title: "Workspace (" + focusName(focus) + ")", Note: "one for each target: its scope, rules, test accounts, notes and chats", Items: items})
		if pick == nil {
			return false
		}
		if pick.Value == "" {
			if c.newWorkspace("", focus) {
				return true
			}
			continue
		}
		if err := c.openWorkspace(pick.Value); err != nil {
			c.say(term.Red, err.Error())
			continue
		}
		return true
	}
}

// newWorkspace makes a workspace and opens it; it asks for what isn't given. false: none was made.
func (c *chat) newWorkspace(name, focus string) bool {
	if focus == "" {
		var ok bool
		if focus, ok = c.chooseFocus(); !ok {
			return false
		}
	}
	first := len(config.Workspaces(c.o.CfgPath)) == 0
	question := "name of the new workspace, e.g. acme: "
	if focus == tools.CTF {
		question = "name of the event, e.g. picoctf: "
	}
	if first && name == "" {
		c.say(term.Plain, "A workspace keeps what belongs to one target: scope, rules, test accounts, notes and chats.")
		if d := config.Default(); c.cfg.Scope != d.Scope || len(c.cfg.Accounts)+len(c.cfg.Headers) > 0 {
			c.say(term.Plain, "What you have set up so far goes into this first one. Its scope: "+c.cfg.Scope)
		}
		question = `name your first workspace, e.g. acme (Enter: "default"): `
	}
	for asked := name == ""; ; {
		if asked {
			text, ok := c.ask(question, false)
			if name = workspaceName(text); !ok || name == "" && !first {
				return false
			}
			if name == "" {
				name = "default"
			}
		}
		err, platform := config.Free(c.o.CfgPath, name), ""
		if err == nil && focus == tools.Bounty {
			var ok bool
			if platform, ok = c.choosePlatform(); !ok {
				if asked {
					continue
				}
				return false
			}
		}
		if err == nil {
			err = config.Create(c.o.CfgPath, name, focus, platform)
		}
		if err == nil {
			if first { // the chats so far were about what is in it
				runs, _ := filepath.Glob(filepath.Join(c.o.Home, ".osm", "runs", "*"))
				for _, r := range runs {
					if runWorkspace(r) == "" {
						markRun(r, name)
					}
				}
			}
			err = c.openWorkspace(name)
		}
		if err == nil {
			c.getReady()
			return true
		}
		c.say(term.Red, err.Error())
		if !asked {
			return false
		}
	}
}

// openWorkspace goes on in another workspace, with a new conversation: nothing of the last target comes along.
func (c *chat) openWorkspace(name string) error {
	if err := config.Use(c.o.CfgPath, name); err != nil {
		return err
	}
	cfg, err := config.Load(c.o.CfgPath)
	if err != nil {
		return err
	}
	c.closeGraph()
	c.fresh()
	c.cfg.Take(cfg)
	c.cfg.MCP = cfg.MCP
	c.extra.MCP, c.extra.HackerOne = servers(c.cfg)
	c.news, c.btws = "", nil
	c.useTarget()
	c.shareScope()
	c.say(term.Green, "workspace "+name+" ("+about(c.cfg)+")")
	c.say(term.Dim, "scope: "+c.cfg.Scope)
	c.show("")
	return nil
}

func (c *chat) deleteWorkspace(name string) {
	cfg, err := config.LoadIn(c.o.CfgPath, name)
	switch {
	case !slices.Contains(config.Workspaces(c.o.CfgPath), name):
		c.say(term.Red, "no workspace "+name)
		return
	case name == c.cfg.Open():
		c.say(term.Red, name+" is open here: open another one first (/workspace)")
		return
	case err == nil:
		c.say(term.Plain, fmt.Sprintf("%s has the scope %s, %d test accounts and its own rules and notes. Its chats and evidence stay in ~/.osm/runs.", name, cfg.Scope, len(cfg.Accounts)))
	}
	if yes, _ := c.ask("delete it for good? type yes: ", false); yes != "yes" {
		c.say(term.Dim, "kept")
		return
	}
	if err := config.Remove(c.o.CfgPath, name); err != nil {
		c.say(term.Red, err.Error())
		return
	}
	c.say(term.Dim, "deleted "+name)
}

// useTarget hands the open workspace's settings to the tools.
func (c *chat) useTarget() {
	e, t := c.extra, c.cfg.Target
	e.Accounts, e.Headers, e.Rate, e.Callback, e.OneBug, e.Guess, e.Done = t.Accounts, t.Headers, t.Rate, t.Callback, t.OneBug, t.Guess, maps.Clone(t.Done)
	e.Memory, e.Focus = c.cfg.NotesFile(c.o.CfgPath), c.cfg.Focus()
	c.cmds.Items = commandsFor(e.Focus)
}

// markRun and runWorkspace: which workspace a run belongs to, "" = none.
func markRun(run, name string) {
	if name != "" {
		os.WriteFile(filepath.Join(run, "workspace"), []byte(name), 0o600)
	}
}

func runWorkspace(run string) string {
	b, _ := os.ReadFile(filepath.Join(run, "workspace"))
	return string(b)
}
