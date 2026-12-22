package main

import (
	"cmp"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"osm/internal/blackboard"
	"osm/internal/evidence"
	"osm/internal/loop"
	"osm/internal/term"
)

// A terminal at least sideMin wide gets a side panel sideW wide, right of the history: the agent's task list,
// its findings and the files it wrote. Everything else, the status line included, takes the rest.
const sideMin, sideW = 140, 32

// sidePanel: what the panel shows. Written by render (the job goroutine: events come in order, one at a time)
// and by endConversation between jobs.
type sidePanel struct {
	tasks []blackboard.Task
	found []evidence.Verdict
	files []string
}

// contentWidth: the history's width, the side panel's left out when the terminal has room for it.
func contentWidth(full func() int) func() int {
	return func() int {
		if w := full(); w >= sideMin {
			return w - sideW
		}
		return full()
	}
}

// sideEvent keeps the panel up to date: a tasks call's list (not a helper's own), each verdict (the latest per
// claim), each file written or edited (wrote: fileView's ok).
func (c *chat) sideEvent(ev loop.Event, wrote bool) {
	c.sideMu.Lock()
	defer c.sideMu.Unlock()
	switch {
	case ev.Kind == "verdict":
		c.side.found = append(slices.DeleteFunc(c.side.found, func(v evidence.Verdict) bool { return v.Claim == ev.Verdict.Claim }), ev.Verdict)
	case ev.Tool == "tasks" && ev.Sub == 0:
		var a struct{ Items []blackboard.Task }
		json.Unmarshal([]byte(ev.Args), &a)
		if ev.Result.Out != cmp.Or((&blackboard.State{Tasks: a.Items}).TaskList(), "task list cleared") {
			return // refused (not loaded, bad items): the engine kept its list, so does the panel
		}
		c.side.tasks = a.Items
	case wrote:
		var a struct{ Path string }
		json.Unmarshal([]byte(ev.Args), &a)
		if r, err := filepath.Rel(c.o.Cwd, a.Path); err == nil && !strings.HasPrefix(r, "..") {
			a.Path = r
		}
		c.side.files = append(slices.DeleteFunc(c.side.files, func(f string) bool { return f == a.Path }), a.Path)
	default:
		return
	}
	c.scr.SetSide(c.sideLines())
}

// sideLines: the panel's lines, each cut to its room; the 10 latest files.
func (c *chat) sideLines() []string {
	s, room := c.scr, sideW-3
	var l []string
	add := func(st term.Style, t string) { l = append(l, s.Style(st, term.Cut(t, room))) }
	head := func(t string) {
		if l != nil {
			l = append(l, "")
		}
		add(term.Bold, t)
	}
	if len(c.side.tasks) > 0 {
		done := 0
		for _, t := range c.side.tasks {
			done += map[bool]int{true: 1}[t.Done]
		}
		head(fmt.Sprintf("Tasks %d/%d", done, len(c.side.tasks)))
		for _, t := range c.side.tasks {
			add(map[bool]term.Style{true: term.Dim, false: term.Plain}[t.Done], map[bool]string{true: "☑ ", false: "☐ "}[t.Done]+t.Text)
		}
	}
	if len(c.side.found) > 0 {
		head("Findings")
		for _, v := range c.side.found {
			add(map[bool]term.Style{true: term.Green, false: term.Red}[v.OK], map[bool]string{true: "✓ ", false: "✗ "}[v.OK]+v.Claim)
		}
	}
	if f := c.side.files; len(f) > 0 {
		head("Files")
		for _, p := range f[max(0, len(f)-10):] {
			if r := []rune(p); len(r) > room-1 { // a path keeps its end: the file's name
				p = "…" + string(r[len(r)-(room-2):])
			}
			add(term.Plain, p)
		}
	}
	if l == nil {
		for _, t := range []string{"The agent's task list, its", "findings and the files it", "writes show here."} {
			add(term.Dim, t)
		}
	}
	return l
}
