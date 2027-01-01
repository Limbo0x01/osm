package main

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"unicode"

	"osm/internal/bounty"
	"osm/internal/term"
)

// scopeImport makes a public bug bounty program's scope osm's, once the user has seen it and said yes.
func (c *chat) scopeImport(ref string) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	var p *bounty.Program
	var err error
	go func() {
		defer close(done)
		p, err = bounty.Fetch(ctx, ref)
	}()
	c.mu.Lock()
	c.phase, c.step = "reading the program's scope", 0
	c.mu.Unlock()
	c.wait(cancel, done)
	c.mu.Lock()
	c.phase = ""
	c.mu.Unlock()
	if ctx.Err() != nil {
		c.say(term.Dim, "stopped; the scope is unchanged")
		return
	}
	if p != nil && (err == nil || len(p.Allow) == 0) { // not thousands of hosts that won't be taken
		c.showProgram(p)
	}
	if err != nil {
		c.say(term.Red, "the scope is unchanged: "+plain(err.Error(), 600))
		return
	}
	c.say(term.Plain, "The scope now: "+c.cfg.Scope)
	if yes, _ := c.ask("Compared it with the program's page? To replace the scope, type yes: ", false); yes != "yes" {
		c.say(term.Dim, "the scope is unchanged")
		return
	}
	c.setScope(p.List)
}

// plain makes a stranger's text one harmless line.
func plain(s string, most int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) { // turns the writing direction, or can't be seen
			return -1
		}
		return r
	}, term.Clean(strings.Join(strings.Fields(s), " ")))
	if r := []rune(s); len(r) > most {
		s = string(r[:most]) + "…"
	}
	return s
}

// showProgram prints what an import would do. What osm can't keep as written comes last, next to the question.
func (c *chat) showProgram(p *bounty.Program) {
	age := "age unknown"
	if !p.Changed.IsZero() {
		age = "last changed " + p.Changed.UTC().Format("2006-01-02 15:04") + " UTC"
	}
	c.say(term.Bold, plain(p.Name, 100)+" ("+p.Platform+": "+plain(p.Handle, 100)+")")
	c.say(term.Dim, "from "+bounty.Source+", "+age)
	why := map[string][]string{}
	var order []string
	for _, n := range p.Left {
		if why[n.Why] == nil {
			order = append(order, n.Why)
		}
		why[n.Why] = append(why[n.Why], plain(n.What, 100))
	}
	if len(order) > 0 {
		c.say(term.Plain, fmt.Sprintf("In the program's scope but left out (%d):", len(p.Left)))
	}
	for _, w := range order {
		l, more := why[w], ""
		if len(l) > 15 {
			l, more = l[:15], fmt.Sprintf(" and %d more", len(l)-15)
		}
		c.say(term.Dim, "  "+plain(w, 300)+": "+strings.Join(l, " · ")+more)
	}
	c.say(term.Green, fmt.Sprintf("Allowed (%d): ", len(p.Allow))+strings.Join(p.Allow, " "))
	c.say(term.Plain, fmt.Sprintf("Excluded (%d): ", len(p.Deny))+strings.Join(p.Deny, " "))
	c.say(term.Dim, "Also excluded: private addresses, so that none of these hosts can lead into your own network")
	if len(p.Inexact) > 0 {
		c.say(term.Yellow, fmt.Sprintf("Exclusions osm can't keep exactly as written (%d):", len(p.Inexact)))
	}
	for _, n := range slices.Compact(p.Inexact) {
		st := term.Yellow
		if strings.HasPrefix(n.Why, "an app") {
			st = term.Dim
		}
		c.say(st, "  "+plain(n.What, 200)+": "+plain(n.Why, 300))
	}
}
