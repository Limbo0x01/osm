package main

import (
	"cmp"
	"context"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"osm/internal/config"
	"osm/internal/loop"
	"osm/internal/model"
	"osm/internal/term"
	"osm/internal/tools"
)

// answersNow: a command that answers during a job: it only looks, or changes what a running job may see change. The
// others would pull the conversation, its folder or its limits from under the job: they wait for its end.
func (c *chat) answersNow(text string) bool {
	name, arg, _ := strings.Cut(strings.TrimSpace(text), " ")
	arg = strings.TrimSpace(arg)
	switch cmp.Or(aliases[name], name) {
	case "/agents":
		return true
	case "/help", "/status", "/cost", "/context", "/tasks", "/findings", "/jobs", "/copy", "/clip", "/doctor", "/skills", "/tools",
		"/think", "/steps", "/btw", "/graph":
		return c.steer
	case "/mode": // plan mode is settled when a job starts
		return c.steer && arg != "plan" && c.mode != "plan"
	case "/memory", "/lessons":
		return c.steer && arg == ""
	}
	return false
}

// otherModel looks up a model that is not the picked one ("provider/model-id"): its provider, id, key and context
// window. net: the job reaches a target, and a server that runs commands for anyone could let it out of the sandbox
// (see job).
func otherModel(cfg *config.Config, name string, net bool) (prov, id string, p config.Provider, key string, err error) {
	one := *cfg
	one.Model = name
	if prov, id, p, _, err = one.Current(); err == nil {
		key, err = p.Key()
	}
	if err == nil && net && config.HostTools(context.Background(), p, nil) {
		err = fmt.Errorf("its server %s runs with llama-server's --tools", p.Options.BaseURL)
	}
	return prov, id, p, key, err
}

// backups hangs the models of /fallback behind cl, which they are like in all but address, key and name. all is the
// smallest context window of cl and them: the conversation must fit the one that takes over. least is the smallest
// of them alone, 0 without any. One that can't be used is noted and left out. fell hears when one takes over.
func backups(cfg *config.Config, cl *model.Client, ctx int, net bool, window func(prov, id string, p config.Provider) int, note, fell func(string)) (all, least int) {
	for _, name := range cfg.Fallback {
		prov, id, p, key, err := otherModel(cfg, name, net)
		if err != nil {
			note(fmt.Sprintf("fallback %s left out: %v", name, err))
			continue
		}
		next := *cl
		next.URL, next.Key, next.Model, next.Name, next.Next = p.Options.BaseURL, key, id, name, nil
		cl.Next, cl.Fell = &next, fell
		w := window(prov, id, p)
		if w <= 0 {
			w = cmp.Or(p.Models[id].Limit.Context, ctx)
		}
		cl, ctx, least = &next, min(ctx, w), min(cmp.Or(least, w), w)
	}
	return ctx, least
}

// agentModels readies the models the kinds of helper name. net: the job reaches a target. next: the fallback models,
// which take over from these too, and least: their smallest context window.
func agentModels(cfg *config.Config, kinds []tools.Agent, net bool, window func(prov, id string, p config.Provider) int, mask []string, next *model.Client, least int) map[string]loop.HelperModel {
	out := map[string]loop.HelperModel{}
	for _, k := range kinds {
		if _, done := out[k.Model]; done || k.Model == "" {
			continue
		}
		one := *cfg
		one.Model = k.Model
		prov, id, p, ctx, err := one.Current()
		key := ""
		if err == nil {
			key, err = p.Key()
		}
		if err == nil && net && config.HostTools(context.Background(), p, nil) { // the jail could escape through it, see job
			err = fmt.Errorf("its server %s runs with llama-server's --tools", p.Options.BaseURL)
		}
		if err != nil {
			out[k.Model] = loop.HelperModel{Err: err.Error()}
			continue
		}
		if w := window(prov, id, p); w > 0 {
			ctx = w
		}
		if next != nil { // the fallback models back a helper's own model too
			ctx = min(ctx, least)
		}
		out[k.Model] = loop.HelperModel{Ctx: ctx, Client: &model.Client{URL: p.Options.BaseURL, Key: key, Model: id, Name: k.Model, HTTP: httpWait, Mask: mask, Next: next}}
	}
	return out
}

func (c *chat) agentDir() string { return filepath.Join(c.o.Home, ".osm", "agents") }

// agentName: "explore: map the API".
func agentName(h loop.Helper) string {
	if h.Kind != "" {
		return h.Kind + ": " + h.Title
	}
	return h.Title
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
		stats := "  waiting for a free place"
		if h.Status == "running" {
			stats = "  " + agentStats(h)
		}
		name := fmt.Sprintf(" Agent %d ", h.ID)
		out = append(out, c.scr.Style(term.Yellow, "●")+c.scr.Style(term.Bold, name)+
			c.scr.Style(term.Plain, term.Cut(agentName(h), max(8, w-len(name)-1-term.StrWidth(stats))))+c.scr.Style(term.Yellow, stats))
		if n := len(h.Log); n > 0 {
			ev := h.Log[n-1]
			out = append(out, c.scr.Style(term.Dim, "  ⎿  "+term.Cut(toolName(ev.Tool)+"("+toolInput(ev.Tool, ev.Args)+")", w-5)))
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
	if n, ok := strings.CutPrefix(arg, "max "); ok {
		m, err := strconv.Atoi(strings.TrimSpace(n))
		if err != nil || m < 1 || m > 16 {
			c.say(term.Red, "usage: /agents max N, 1 to 16")
			return
		}
		c.save(func(f *config.Config) { f.AtOnce = m })
		c.say(term.Dim, fmt.Sprintf("up to %d agents at once, from the next message on", m))
		return
	}
	num, stop := strings.CutPrefix(arg, "stop ")
	n, err := strconv.Atoi(strings.TrimSpace(num))
	switch {
	case arg == "" && len(hs) == 0:
		c.say(term.Dim, "no agents yet: the model starts them for work it can split, or ask for it (\"use 3 agents to ...\")")
		for _, a := range tools.Agents(c.agentDir()) {
			c.say(term.Plain, term.Cut(fmt.Sprintf("  %-12s %s", a.Name, a.Desc), c.o.Width()))
		}
		c.say(term.Dim, "your own kinds: ~/.osm/agents/NAME.md, from the next conversation on")
	case arg == "":
		for _, h := range hs {
			c.say(agentColor[h.Status], fmt.Sprintf("  %d  %-8s %s  (%s)", h.ID, h.Status, agentName(h), agentStats(h)))
		}
		c.say(term.Dim, "/agents N shows one's calls and report")
	case err != nil:
		c.say(term.Red, "usage: /agents [N | stop N | max N]")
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
		c.say(term.Bold, fmt.Sprintf("agent %d  %s", h.ID, agentName(h)))
		c.say(agentColor[h.Status], "  Status:   "+h.Status)
		c.say(term.Plain, "  Runtime:  "+agentStats(h))
		if h.Model != "" {
			c.say(term.Plain, "  Model:    "+h.Model)
		}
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
