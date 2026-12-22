package main

import (
	"fmt"
	"strconv"
	"strings"

	"osm/internal/loop"
	"osm/internal/term"
)

// agentsNow: /agents is about the job that runs, so it answers during one; other input waits for its end.
func agentsNow(text string) bool {
	f := strings.Fields(text)
	return len(f) > 0 && (f[0] == "/agents" || aliases[f[0]] == "/agents")
}

func agentStats(h loop.Helper) string {
	return fmt.Sprintf("%s · %d tool calls · %s tokens", took(h.Took), h.Calls, kilo(h.Tokens))
}

// agentLines draws the helpers at work above the running commands, each with its latest call.
func (c *chat) agentLines(w int) []string {
	if c.eng == nil {
		return nil
	}
	var out []string
	for _, h := range c.eng.Helpers() {
		if h.Status != "running" && h.Status != "waiting" {
			continue
		}
		stats := "  ⋯ waiting for a free place"
		if h.Status == "running" {
			stats = "  ⋯ " + agentStats(h)
		}
		name := fmt.Sprintf(" agent %d ", h.ID)
		out = append(out, c.scr.Style(term.Cyan, "▸")+c.scr.Style(term.Bold, name)+
			c.scr.Style(term.Plain, term.Cut(h.Title, max(8, w-len(name)-1-term.StrWidth(stats))))+c.scr.Style(term.Yellow, stats))
		if n := len(h.Log); n > 0 {
			ev := h.Log[n-1]
			out = append(out, c.scr.Style(term.Dim, "  "+term.Cut(ev.Tool+" "+toolInput(ev.Tool, ev.Args), w-2)))
		}
	}
	if out != nil {
		out = append(out, c.scr.Style(term.Dim, term.Cut("  /agents N shows one, /agents stop N ends it", w)))
	}
	return out
}

// agents lists the conversation's helpers, shows one (its task, calls and report) or stops one.
func (c *chat) agents(arg string) {
	var hs []loop.Helper
	if c.eng != nil {
		hs = c.eng.Helpers()
	}
	num, stop := strings.CutPrefix(arg, "stop ")
	n, err := strconv.Atoi(strings.TrimSpace(num))
	switch {
	case arg == "" && len(hs) == 0:
		c.say(term.Dim, "no agents yet: the model starts them for work it can split, or ask for it (\"use 3 agents to ...\")")
	case arg == "":
		for _, h := range hs {
			c.say(agentColor[h.Status], fmt.Sprintf("  %d  %-8s %s  (%s)", h.ID, h.Status, h.Title, agentStats(h)))
		}
		c.say(term.Dim, "/agents N shows one's calls and report")
	case err != nil:
		c.say(term.Red, "usage: /agents [N | stop N]")
	case n < 1 || n > len(hs):
		c.say(term.Red, fmt.Sprintf("no agent %d", n))
	case stop:
		if err := c.eng.StopHelper(n); err != nil {
			c.say(term.Red, err.Error())
			return
		}
		c.say(term.Dim, fmt.Sprintf("stopping agent %d", n))
	default:
		h := hs[n-1]
		c.say(term.Bold, fmt.Sprintf("agent %d  %s", h.ID, h.Title))
		c.say(agentColor[h.Status], "  Status:   "+h.Status)
		c.say(term.Plain, "  Runtime:  "+agentStats(h))
		c.say(term.Plain, "  Task:     "+strings.ReplaceAll(h.Task, "\n", "\n            "))
		for _, ev := range h.Log {
			c.showCall(ev, "  ")
		}
		if h.Report == "" {
			c.say(term.Dim, "  no report yet")
			return
		}
		c.say(term.Bold, "  Report")
		c.scr.Print(c.scr.Markdown(h.Report, c.o.Width())...)
	}
}

var agentColor = map[string]term.Style{"running": term.Yellow, "waiting": term.Dim, "done": term.Green, "failed": term.Red, "stopped": term.Red}
