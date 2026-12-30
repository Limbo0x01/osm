package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"osm/internal/config"
	"osm/internal/report"
	"osm/internal/term"
	"osm/internal/tools"
)

// aliases: other agents' names for osm's commands (Claude Code, opencode), so the habit works here too.
var aliases = map[string]string{"/model": "/models", "/reset": "/clear", "/usage": "/cost", "/todos": "/tasks",
	"/config": "/status", "/permissions": "/mode", "/rewind": "/undo", "/bashes": "/jobs", "/sessions": "/resume",
	"/quit": "/exit", "/q": "/exit", "/target": "/scope", "/effort": "/think", "/stats": "/cost", "/version": "/status",
	"/flags": "/findings", "/helpers": "/agents", "/ws": "/workspace", "/workspaces": "/workspace"}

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
	c.fresh()
	c.say(term.Dim, "cleared: a new conversation (/resume brings back an earlier one)")
}

func (c *chat) fresh() {
	c.endConversation()
	c.vmu.Lock()
	c.views, c.sel, c.turns = nil, -1, nil
	c.vmu.Unlock()
	c.scr.Clear()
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
		{"target", "workspace " + shownWorkspace(c.cfg)},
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

// report writes the proven bugs to file, in the format its extension names (default report-DATE-TIME.md here).
func (c *chat) report(file string) {
	var fs []report.Finding
	if c.eng != nil {
		fs = report.From(c.eng.State)
	}
	if len(fs) == 0 {
		c.say(term.Dim, "no proven bugs to report yet: /findings shows what there is, /writeup has the model write one from the evidence")
		return
	}
	file = cmp.Or(file, "report-"+time.Now().Format("20060102-150405")+".md")
	b, err := report.Write(file, fs, versionString())
	if err == nil {
		err = c.newFile(file, string(b))
	}
	if err != nil {
		c.say(term.Red, "report: "+err.Error())
		return
	}
	c.say(term.Green, fmt.Sprintf("saved %d bugs to %s. It shows your test accounts' private values: read it before you send it", len(fs), file))
}

// export writes the conversation as markdown, tool output whole, to file (default osm-DATE-TIME.md here).
// An existing file is left alone.
func (c *chat) export(file string) {
	if len(c.msgs) == 0 {
		c.say(term.Dim, "nothing to export yet")
		return
	}
	file = cmp.Or(file, "osm-"+time.Now().Format("20060102-150405")+".md")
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
	if err := c.newFile(file, b.String()); err != nil {
		c.say(term.Red, "export: "+err.Error())
		return
	}
	c.say(term.Dim, fmt.Sprintf("exported %d messages to %s", n, file))
}

// copyAnswer puts the last answer on the clipboard, as the model wrote it (markdown).
func (c *chat) copyAnswer() {
	for i := len(c.msgs) - 1; i >= 0; i-- {
		if m := c.msgs[i]; m.Role == "assistant" && strings.TrimSpace(m.Content) != "" {
			c.copied(c.scr.Copy(term.Clean(strings.TrimSpace(m.Content))), "the last answer, ")
			c.say(term.Dim, c.notice)
			return
		}
	}
	c.say(term.Dim, "no answer yet")
}

// retry sends your last message again. If it reached the model, the conversation goes back to before it (what
// its commands did on the target stays done).
func (c *chat) retry() {
	if c.again.msg == "" {
		c.say(term.Dim, "nothing to retry yet")
		return
	}
	for i := len(c.msgs) - 1; i >= 0 && c.again.sent != ""; i-- {
		if m := c.msgs[i]; m.Role == "user" && m.Content == c.again.sent {
			c.msgs = c.msgs[:i]
			break
		}
	}
	c.say(term.Dim, "retrying: "+c.again.msg)
	c.pursue = c.again.rounds
	c.job(c.again.msg)
}

// findings: what the agent proved (with the proof's exec id) or couldn't (why), and the files it wrote.
func (c *chat) findings() {
	c.sideMu.Lock()
	defer c.sideMu.Unlock()
	if len(c.side.found) == 0 && len(c.side.files) == 0 {
		c.say(term.Dim, "nothing yet: a claim the agent proves from a command's output shows here with ✓, one it can't with ✗")
		return
	}
	for _, v := range c.side.found {
		if v.OK {
			c.say(term.Green, fmt.Sprintf("  ✓ %s  (proof %s)", v.Claim, v.ExecID))
		} else {
			c.say(term.Red, fmt.Sprintf("  ✗ %s: %s", v.Claim, v.Reason))
		}
	}
	if len(c.side.files) > 0 {
		c.say(term.Plain, "  files: "+strings.Join(c.side.files, ", "))
	}
}

// doctor checks what jobs need: the model answers, its key, the jail, no kill switch left behind, a clipboard,
// the usual tools. ✓ fine, ✗ broken, ! works with less.
func (c *chat) doctor() {
	line := func(mark, what, msg string) {
		st := map[string]term.Style{"✓": term.Green, "✗": term.Red, "!": term.Yellow}[mark]
		c.say(st, fmt.Sprintf("  %s %-9s %s", mark, what, msg))
	}
	ctx := context.Background()
	if prov, id, p, _, err := c.cfg.Current(); err != nil {
		line("✗", "model", err.Error()+" (/models)")
	} else {
		if _, err := p.Key(); err != nil {
			line("✗", "key", err.Error()+" (/connect "+prov+")")
		}
		ids, up := config.Serves(ctx, p)
		switch {
		case !up:
			line("✗", "model", p.Options.BaseURL+" doesn't answer: is the server running? (/models)")
		case id != "" && !slices.Contains(ids, id):
			line("✗", "model", fmt.Sprintf("%s answers but doesn't serve %s (/models)", p.Options.BaseURL, id))
		default:
			line("✓", "model", c.modelName()+" at "+p.Options.BaseURL)
		}
		if up && config.HostTools(ctx, p, nil) {
			line("!", "server", "started with llama-server's --tools: jobs naming a URL are refused (restart it without --tools)")
		}
	}
	if tools.JailWorks() {
		line("✓", "jail", "bubblewrap and prlimit: commands run jailed")
	} else {
		line("✗", "jail", "bubblewrap or prlimit not usable: run agent/setup.sh")
	}
	if err := tools.NetJailWorks(); err == nil {
		line("✓", "network", "pasta and nftables: jobs reach only the scope")
	} else {
		line("✗", "network", "jobs that name a target won't run: "+err.Error())
	}
	if _, err := os.Stat(c.o.Kill); err == nil {
		line("✗", "kill", c.o.Kill+" exists: every job stops at once (delete it)")
	} else {
		line("✓", "kill", "no kill switch file")
	}
	if t := term.ClipboardTool(); t != "" {
		line("✓", "clipboard", t)
	} else {
		line("!", "clipboard", "no wl-copy, xclip or xsel: copies go by OSC 52 and ~/.osm/clipboard.txt only")
	}
	var have, miss []string
	for _, p := range programs {
		if p.path() != "" {
			have = append(have, p.name)
		} else {
			miss = append(miss, p.name)
		}
	}
	if len(miss) == 0 {
		line("✓", "tools", strings.Join(have, " "))
	} else {
		line("!", "tools", "missing "+strings.Join(miss, " ")+" (/install-tools) · have "+cmp.Or(strings.Join(have, " "), "none"))
	}
}

// newFile writes a file in the folder osm was started in, owner-only (it may hold flags and keys), never over another.
// The agent can write in that folder too: a link it left there must not lead out of it.
func (c *chat) newFile(file, text string) error {
	const how = os.O_WRONLY | os.O_CREATE | os.O_EXCL
	var f *os.File
	var err error
	if filepath.IsAbs(file) {
		f, err = os.OpenFile(file, how, 0o600)
	} else if dir, e := os.OpenRoot(c.o.Cwd); e != nil {
		err = e
	} else {
		f, err = dir.OpenFile(file, how, 0o600)
		dir.Close()
		file = filepath.Join(c.o.Cwd, file)
	}
	if errors.Is(err, os.ErrExist) {
		return errors.New(file + " exists: give another name")
	}
	if err != nil {
		return err
	}
	_, err = f.WriteString(text)
	return errors.Join(err, f.Close())
}
