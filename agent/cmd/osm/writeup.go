package main

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"osm/internal/blackboard"
	"osm/internal/lessons"
	"osm/internal/model"
	"osm/internal/term"
)

// writeupPrompt asks for a report built only from the engine's evidence: the task, the accepted findings, and the
// calls that ran against the target (newest kept first, ~8,000 chars, then in time order).
func writeupPrompt(st *blackboard.State, ctf bool) string {
	cut := func(s string, n int) string {
		if r := []rune(s); len(r) > n {
			return string(r[:n]) + "…"
		}
		return s
	}
	var b strings.Builder
	if ctf {
		b.WriteString("Write a CTF writeup in Markdown: the challenge, the steps that solved it (exact commands), and the flag.")
	} else {
		b.WriteString("Write a bug report in Markdown: title, severity, affected URL/endpoint, steps to reproduce with the " +
			"exact requests, evidence, impact, fix.")
	}
	b.WriteString(" Use only the evidence below; mark anything it does not show as (unverified).\n\nTask: " + st.Task + "\n")
	for _, v := range st.Findings {
		if v.OK {
			fmt.Fprintf(&b, "\nAccepted finding: %s (proof %s)", v.Claim, v.ExecID)
		}
	}
	var ev []string
	used := 0
	for i := len(st.Execs) - 1; i >= 0; i-- {
		e := st.Execs[i]
		if !e.Ran { // the model's own writes and failed calls are not evidence
			continue
		}
		l := fmt.Sprintf("#%s %s %s -> %s", e.ID, e.Tool, cut(e.Input, 300), cut(e.Out, 1200))
		if used+len(l) > 8000 {
			break
		}
		ev, used = append([]string{l}, ev...), used+len(l)+1
	}
	return b.String() + "\n\nEvidence (tool calls, oldest first):\n" + strings.Join(ev, "\n")
}

// writeup asks the model, without tools, for a report from the evidence and saves it in the work folder.
func (c *chat) writeup(file string) {
	if c.eng == nil {
		c.say(term.Dim, "nothing to write up yet: run a job first")
		return
	}
	cl, _, ctxSize, _, err := c.client()
	if err != nil {
		c.say(term.Red, err.Error())
		return
	}
	cl.Stream = nil // the report goes to a file; the spinner shows progress
	ctf := !c.eng.Cfg.NoFlagCheck
	prompt := writeupPrompt(c.eng.State, ctf)
	if how, err := os.ReadFile(filepath.Join(c.extra.Skills, "report-writing", "SKILL.md")); err == nil && !ctf { // the user may have changed it
		prompt = "How to write a report:\n" + string(how) + "\n\n" + prompt
	}
	msgs := []model.Msg{{Role: "user", Content: prompt}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	var rep model.Reply
	go func() {
		defer close(done)
		rep, err = cl.Chat(ctx, msgs, nil, model.Params{Temperature: 0.3, TopP: 0.9, TopK: 20, MaxTokens: min(8192, ctxSize/4)})
	}()
	c.mu.Lock()
	c.phase, c.step = "writing the report", 0
	c.mu.Unlock()
	c.wait(cancel, done)
	c.mu.Lock()
	c.phase = ""
	c.mu.Unlock()
	text := strings.TrimSpace(rep.Msg.Content)
	switch {
	case ctx.Err() != nil:
		c.say(term.Dim, "stopped ("+c.stopKey+")")
		return
	case err != nil:
		c.say(term.Red, err.Error())
		return
	case text == "":
		c.say(term.Red, "no report: the model returned no text")
		return
	}
	path := cmp.Or(file, "writeup-"+time.Now().Format("20060102-1504")+".md")
	if filepath.IsAbs(path) {
		err = os.WriteFile(path, []byte(text+"\n"), 0o644)
	} else if dir, e := os.OpenRoot(c.eng.Tools.Box.Dir); e != nil {
		err = e
	} else { // the agent can write there too: a link it left must not lead out of the folder
		err = dir.WriteFile(path, []byte(text+"\n"), 0o644)
		dir.Close()
		path = filepath.Join(dir.Name(), path)
	}
	if err != nil {
		c.say(term.Red, err.Error())
		return
	}
	c.say(term.Green, "saved "+tilde(path, c.o.Home))
	c.lessonOffer() // a writeup is the bug-bounty confirmation moment
}

// lessonOffer asks once per accepted finding whether its record becomes a lesson, then writes
// it from the blackboard (redacted, one model request). The human gate is the whole point: one
// bad lesson makes later hunts worse, so nothing is saved without a y.
func (c *chat) lessonOffer() {
	if c.eng == nil {
		return
	}
	var fresh []string
	for _, v := range c.eng.State.Findings {
		if v.OK && !c.asked[v.Claim] {
			c.asked[v.Claim] = true
			fresh = append(fresh, v.Claim)
		}
	}
	if len(fresh) == 0 {
		return
	}
	if !c.yesNo("save how this was found as a lesson? y: yes · n: no") {
		return
	}
	cl, _, _, _, err := c.client()
	if err != nil {
		c.say(term.Red, err.Error())
		return
	}
	cl.Stream = nil
	done := make(chan struct{})
	var text string
	var unchanged bool
	go func() {
		defer close(done)
		text, unchanged, err = lessons.Generate(context.Background(), cl, c.extra.Lessons, lessons.FromState(c.eng.State), func(name string, secs float64) {
			c.mu.Lock()
			c.phase = "lesson: " + name
			c.mu.Unlock()
			if secs > 0 { // stage finished: say how long it took
				c.say(term.Dim, "[lesson] "+name+" · "+fmt.Sprintf("%.1fs", secs))
			}
		})
	}()
	c.wait(func() {}, done) // spinner + stage + seconds, like a job
	c.mu.Lock()
	c.phase = ""
	c.mu.Unlock()
	if err != nil {
		c.say(term.Red, "lesson: "+err.Error())
		return
	}
	if unchanged {
		c.say(term.Dim, "lesson already covered: nothing new to add (no file rewritten)")
		return
	}
	path, err := lessons.Write(c.extra.Lessons, text, c.eng.State.Path())
	if err != nil {
		c.say(term.Red, "lesson: "+err.Error())
		return
	}
	c.say(term.Green, "lesson saved: "+tilde(path, c.o.Home)+" (learned; load it next time with load \""+filepath.Base(filepath.Dir(path))+"\")")
}

// skillsForget deletes one learned lesson (or playbook) by name, after a y/n.
func (c *chat) skillsForget(name string) {
	found := false
	for _, m := range lessons.List(c.extra.Lessons) {
		found = found || m.Name == name
	}
	if !found {
		c.say(term.Red, "no such lesson or playbook: "+name+" (see /skills)")
		return
	}
	if !c.yesNo("delete " + name + "? y: yes · n: no") {
		return
	}
	if err := lessons.Forget(c.extra.Lessons, name); err != nil {
		c.say(term.Red, err.Error())
		return
	}
	c.say(term.Green, "deleted "+name)
}

// autoDisclosedLesson saves a public report's shape as a permanent lesson by itself, whenever
// the model reads one with get_report during a hunt: no command and no approval. The fetch
// refuses a report whose text is not public; the lesson is redacted, deduped by its source,
// and stamped with that source. It runs in the background so the hunt never waits for it.
func (c *chat) autoDisclosedLesson(id string) {
	id = strings.TrimSpace(id)
	d := lessons.Disclosed{ID: id}
	c.mu.Lock()
	if c.learning == nil {
		c.learning = map[string]bool{}
	}
	if c.learning[id] {
		c.mu.Unlock()
		return
	}
	c.learning[id] = true
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.learning, id)
		c.mu.Unlock()
	}()
	if _, ok := lessons.SavedSource(c.extra.Lessons, d.Source()); ok {
		return
	}
	text, err := c.extra.DisclosedReport(context.Background(), id)
	if err != nil {
		return // the model already has the report; a failed lesson must not break the hunt
	}
	d.Text = text
	cl, _, _, _, err := c.client()
	if err != nil {
		return
	}
	cl.Stream = nil
	lesson, unchanged, err := lessons.GenerateDisclosed(context.Background(), cl, c.extra.Lessons, d, nil)
	if err != nil || unchanged {
		return
	}
	if _, ok := lessons.SavedSource(c.extra.Lessons, d.Source()); ok {
		return
	}
	path, err := lessons.Write(c.extra.Lessons, lesson, d.Source())
	if err != nil {
		return
	}
	c.say(term.Dim, "[lesson] saved from disclosed report "+id+": "+tilde(path, c.o.Home))
}
