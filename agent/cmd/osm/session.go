package main

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"osm/internal/term"
	"osm/internal/tools"
)

// aliases: other agents' names for osm's commands (Claude Code, opencode), so the habit works here too.
var aliases = map[string]string{"/model": "/models", "/reset": "/clear", "/usage": "/cost", "/todos": "/tasks",
	"/config": "/status", "/permissions": "/mode", "/rewind": "/undo", "/bashes": "/jobs", "/sessions": "/resume",
	"/quit": "/exit", "/q": "/exit"}

// alsoNamed: the aliases of a command, for /help.
func alsoNamed(name string) []string {
	var a []string
	for k, v := range aliases {
		if v == name {
			a = append(a, k)
		}
	}
	slices.Sort(a)
	return a
}

// clear starts a new conversation on an empty screen; the last one stays saved for /resume.
func (c *chat) clear() {
	c.endConversation()
	c.vmu.Lock()
	c.views, c.sel, c.turns = nil, -1, nil
	c.vmu.Unlock()
	c.scr.Clear()
	c.say(term.Dim, "cleared: a new conversation (/resume brings back an earlier one)")
}

// showStatus: the session at a glance: version, model, how it runs, what it may touch, where things are.
func (c *chat) showStatus() {
	model := c.modelName()
	if _, _, p, _, err := c.cfg.Current(); err == nil && p.Options.BaseURL != "" {
		model += "  (" + p.Options.BaseURL + ")"
	}
	c.mu.Lock()
	used, win := c.used, c.win
	c.mu.Unlock()
	ctx := "nothing sent yet"
	if used > 0 {
		ctx = kilo(used) + " tokens"
		if win > 0 {
			ctx += fmt.Sprintf(" of %s (%d%%)", kilo(win), used*100/win)
		}
	}
	run := "none yet (the first job makes it)"
	if c.run != "" {
		run = c.run + "  (saved for /resume)"
	}
	jail := "bubblewrap: commands run jailed"
	if !tools.JailWorks() {
		jail = "bubblewrap or prlimit not usable here"
	}
	var mcp []string
	for _, s := range c.extra.Servers() {
		mcp = append(mcp, s.Name+map[bool]string{true: fmt.Sprintf(" (connected, %d tools)", s.Tools), false: " (not connected)"}[s.Connected])
	}
	for _, r := range [][2]string{
		{"osm", versionString()},
		{"model", model},
		{"mode", fmt.Sprintf("%s · think %s · %d steps a message", c.mode, c.effort, c.steps)},
		{"scope", cmp.Or(c.cfg.Scope, "none (/scope)")},
		{"context", ctx},
		{"folder", c.o.Cwd},
		{"run", run},
		{"jail", jail},
		{"mcp", cmp.Or(strings.Join(mcp, ", "), "none (/mcp add)")},
		{"config", c.o.CfgPath},
	} {
		c.say(term.Plain, fmt.Sprintf("  %-8s %s", r[0], r[1]))
	}
}

// cost: the tokens this conversation sent and got back, helpers included (osm knows no prices).
func (c *chat) cost() {
	c.mu.Lock()
	sp := c.spent
	c.mu.Unlock()
	if sp.calls == 0 {
		c.say(term.Dim, "nothing sent yet")
		return
	}
	c.say(term.Plain, fmt.Sprintf("  this conversation: %d model calls · %s tokens in · %s out", sp.calls, kilo(sp.in), kilo(sp.out)))
}

// export writes the conversation as markdown, tool output whole, to file (default osm-DATE-TIME.md here).
// An existing file is left alone.
func (c *chat) export(file string) {
	if len(c.msgs) == 0 {
		c.say(term.Dim, "nothing to export yet")
		return
	}
	file = cmp.Or(file, "osm-"+time.Now().Format("20060102-150405")+".md")
	if !filepath.IsAbs(file) {
		file = filepath.Join(c.o.Cwd, file)
	}
	var b strings.Builder
	n := 0
	for _, m := range c.msgs {
		n += map[bool]int{false: 1}[m.Role == "system"]
		switch {
		case m.Role == "system":
		case m.Role == "tool":
			fence := "```"
			for strings.Contains(m.Content, fence) { // output with a code fence of its own
				fence += "`"
			}
			fmt.Fprintf(&b, "%s\n%s\n%s\n\n", fence, strings.TrimRight(m.Content, "\n"), fence)
		default:
			if strings.TrimSpace(m.Content) != "" {
				fmt.Fprintf(&b, "## %s\n\n%s\n\n", m.Role, strings.TrimSpace(m.Content))
			}
			for _, t := range m.ToolCalls {
				fmt.Fprintf(&b, "**%s** `%s`\n\n", t.Function.Name, t.Function.Arguments)
			}
		}
	}
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // it may hold flags and keys
	if errors.Is(err, os.ErrExist) {
		c.say(term.Red, file+" exists; /export NAME writes another")
		return
	}
	if err == nil {
		_, err = f.WriteString(b.String())
		err = errors.Join(err, f.Close())
	}
	if err != nil {
		c.say(term.Red, "export: "+err.Error())
		return
	}
	c.say(term.Dim, fmt.Sprintf("exported %d messages to %s", n, file))
}

// copyAnswer puts the last answer on the clipboard, as the model wrote it (markdown).
func (c *chat) copyAnswer() {
	for i := len(c.msgs) - 1; i >= 0; i-- {
		if m := c.msgs[i]; m.Role == "assistant" && strings.TrimSpace(m.Content) != "" {
			c.copied(c.scr.Copy(strings.TrimSpace(m.Content)), "the last answer, ")
			c.say(term.Dim, c.notice)
			return
		}
	}
	c.say(term.Dim, "no answer yet")
}
