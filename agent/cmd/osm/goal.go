package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"osm/internal/loop"
	"osm/internal/model"
	"osm/internal/scope"
	"osm/internal/term"
)

const (
	goalRounds = 10  // the most, unless the user says otherwise
	goalSteps  = 40  // a round's
	goalCalls  = 120 // a round's
	guideFile  = "guide.jsonl"
)

// bugTalk: with huntTalk, a wish for a bug, which only osm's proof makes true.
var bugTalk = regexp.MustCompile(`(?i)\b(bugs?|vuln\w*|exploit\w*|idor|bola|xss|sqli|ssrf|rce|injections?|flaws?)\b`)

func needsProof(goal string) bool {
	return flagTalk.MatchString(goal) || huntTalk.MatchString(goal) && bugTalk.MatchString(goal)
}

// outside: the goal names a URL that the scope doesn't allow; "" if not.
func outside(sc scope.Scope, goal string) string {
	for _, u := range urlRE.FindAllString(goal, -1) {
		if u = strings.TrimRight(u, ".,:;!?)"); sc.CheckURL(u) != nil {
			return u + " is outside the scope (" + sc.String() + "). Only the user can change it, with /scope in the osm chat"
		}
	}
	return ""
}

// goal works on arg in rounds (/goal).
func (c *chat) goal(arg string) {
	if n, ok := strings.CutPrefix(arg, "max "); ok {
		if k, err := strconv.Atoi(strings.TrimSpace(n)); err == nil && k > 0 {
			c.goalMax = k
			c.say(term.Dim, fmt.Sprintf("a goal takes at most %d rounds", k))
			return
		}
	}
	word, more, _ := strings.Cut(arg, " ")
	resume := word == "resume"
	switch {
	case arg == "":
		c.say(term.Dim, fmt.Sprintf("usage: /goal TEXT works until the goal is reached, at most %d rounds (/goal max N). What you type meanwhile guides it; Esc stops it, /goal resume [HINT] goes on.", c.goalMax))
		return
	case c.mode == "plan":
		c.say(term.Red, "plan mode changes nothing, so it can't reach a goal: /mode yolo, auto or ask first")
		return
	}
	if resume {
		var g *loop.Goal
		if c.eng != nil {
			g = loop.LoadGoal(filepath.Dir(c.eng.State.Path()))
		}
		if g == nil || g.Status == "met" {
			c.say(term.Red, "no goal in this conversation is left to go on with. One from an earlier session: osm -resume ~/.osm/runs/ID/state.json")
			return
		}
		if more = strings.TrimSpace(more); more != "" {
			g.Added += "\n\nThe user added: " + more
		}
		c.goOn, arg = g, g.Goal+g.Added
	}
	if sc, err := scope.Parse(c.cfg.Scope); err == nil {
		if why := outside(sc, arg); why != "" {
			c.say(term.Red, "not run: "+why)
			c.goOn = nil
			return
		}
	}
	if c.msgs == nil {
		c.msgs = []model.Msg{c.system()}
	}
	c.pursue = c.goalMax
	c.job(arg)
}

// guideReader reads what a supervisor added to path since the last call: one JSON string per line. had: the task of a goal
// that goes on, with what it was told before.
func guideReader(path, had string) func() []string {
	at := 0
	return func() (out []string) {
		b, err := os.ReadFile(path)
		if err != nil || len(b) <= at {
			return nil
		}
		end := bytes.LastIndexByte(b, '\n') + 1 // a line still being written waits
		for _, l := range bytes.Split(b[at:max(at, end)], []byte("\n")) {
			var s string
			if json.Unmarshal(l, &s) == nil && strings.TrimSpace(s) != "" && !strings.Contains(had, "The user added: "+s) {
				out = append(out, s)
			}
		}
		at = max(at, end)
		return out
	}
}
