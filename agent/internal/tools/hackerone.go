package tools

import (
	"cmp"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"osm/internal/mcp"
)

// HackerOne's public reports and programs' rules, through an MCP server that osm brings along. It runs outside the jail,
// as every MCP server does, talks to hackerone.com only, and starts when the model loads "hackerone", not before.

//go:embed hackerone.py
var hackeronePy string

//go:embed hackerone.md
var hackeroneGuide string

const (
	h1      = "hackerone"
	h1Blurb = "bounty programs: their rules, and whether a bug was reported before"
	h1Token = "HACKERONE_API_TOKEN"
	h1Out   = 8000 // more than a part of hackerone.py (PART), so osm cuts none: read from a file, others' reports would pass for evidence
)

var h1Talk = regexp.MustCompile(`(?i)\bhacker[ -]?one\b|\bbug[ -]?bount(y|ies)\b|\bdisclosed (bug )?reports?\b|\bduplicate reports?\b|\b(bug|finding|vuln\w*)\b.*\b(duplicates?|dupes?|reported (before|already)|already reported)\b|\b(duplicates?|dupes?|already reported)\b.*\b(bug|finding|vuln\w*)\b`)

// Servers splits config.json's servers: those that are on, and osm's own for HackerOne. An entry named hackerone without
// a command or URL is that one's settings; with one, it is the user's server and takes its place (nil).
func Servers(conf map[string]mcp.Server) (theirs map[string]mcp.Server, own *mcp.Server) {
	set := conf[h1]
	builtin := set.URL == "" && len(set.Command) == 0
	theirs = maps.Clone(conf)
	maps.DeleteFunc(theirs, func(n string, s mcp.Server) bool { return s.Off || n == h1 && builtin })
	if set.Off || !builtin {
		return theirs, nil
	}
	env := maps.Clone(set.Env)
	if env == nil {
		env = map[string]string{}
	}
	env[h1Token] = HackerOneToken(set) // a server gets no key from osm's environment by itself
	return theirs, &mcp.Server{Command: []string{"python3", "-I", "-c", hackeronePy}, Env: env, Hide: set.Hide}
}

// HackerOneToken is the user's API token, to be masked; "" = none.
func HackerOneToken(s mcp.Server) string { return cmp.Or(s.Env[h1Token], os.Getenv(h1Token)) }

// ownH1: name is a tool of the server osm brought along, not of one the user calls hackerone.
func (x *Extra) ownH1(name string) bool {
	return x.HackerOne != nil && strings.HasPrefix(name, "mcp__"+h1+"__")
}

func (x *Extra) maskH1(s string) string {
	if k := strings.TrimSpace(HackerOneToken(*x.HackerOne)); k != "" {
		s = strings.ReplaceAll(s, k, "[masked]")
	}
	return s
}

// offerHackerOne: the guide, once, for a task about bug bounties.
func (t *Tools) offerHackerOne(task string) string {
	if t.Extra == nil || t.Extra.HackerOne == nil || t.Extra.Review || t.h1Told || !h1Talk.MatchString(task) {
		return ""
	}
	t.h1Told = true
	return strings.TrimSpace(hackeroneGuide)
}

func (t *Tools) loadHackerOne(ctx context.Context, in string) Result {
	x := t.Extra
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.conns[h1] == nil {
		if _, err := exec.LookPath(x.HackerOne.Command[0]); err != nil {
			return Result{Input: in, Out: "(no HackerOne here: it needs Python 3, and " + x.HackerOne.Command[0] + " isn't installed. Tell the user, and go on without it)"}
		}
		if _, err := x.connect(ctx, h1, *x.HackerOne); err != nil {
			return Result{Input: in, Out: "(no HackerOne here: " + x.maskH1(err.Error()) + ". Tell the user, and go on without it)"}
		}
	}
	again := slices.ContainsFunc(t.loaded, x.ownH1) // the conversation was shortened, and the guide with it
	var names []string
	for _, tl := range x.conns[h1].Tools {
		name := "mcp__" + h1 + "__" + tl.Name
		names = append(names, name)
		if !slices.Contains(t.loaded, name) {
			t.loaded = append(t.loaded, name)
		}
	}
	out := "loaded " + strings.Join(names, ", ")
	if !t.h1Told || again {
		t.h1Told = true
		out += "\n" + strings.TrimSpace(hackeroneGuide)
	}
	return Result{Input: in, Out: out}
}

// DisclosedReport fetches one public report whole, for the lesson saved by itself when the
// model reads a report: osm's own server is already running then. Parts are joined; a report whose text is not
// public is refused, so only what the program published can become a lesson.
func (x *Extra) DisclosedReport(ctx context.Context, id string) (string, error) {
	if x.HackerOne == nil {
		return "", fmt.Errorf("HackerOne is off here (config.json), so no disclosed report can be fetched")
	}
	if id == "" || strings.TrimLeft(id, "0123456789") != "" {
		return "", fmt.Errorf("a disclosed report id is the number in its address")
	}
	x.mu.Lock()
	conn := x.conns[h1]
	if conn == nil {
		if _, err := exec.LookPath(x.HackerOne.Command[0]); err != nil {
			x.mu.Unlock()
			return "", fmt.Errorf("no HackerOne here: it needs Python 3, and %s isn't installed", x.HackerOne.Command[0])
		}
		c, err := x.connect(ctx, h1, *x.HackerOne)
		if err != nil {
			x.mu.Unlock()
			return "", fmt.Errorf("HackerOne: %s", x.maskH1(err.Error()))
		}
		conn = c
	}
	x.mu.Unlock()
	var whole strings.Builder
	for part := 1; part <= 20; part++ { // 20 parts of 7500: past that it is not a lesson, it is a book
		args, _ := json.Marshal(map[string]any{"id": mustAtoi(id), "part": part})
		out, err := conn.Call(ctx, "get_report", args)
		if err != nil {
			return "", fmt.Errorf("HackerOne: %s", x.maskH1(err.Error()))
		}
		text, more := h1Part(out)
		whole.WriteString(text)
		if !more {
			break
		}
	}
	out := x.maskH1(whole.String())
	if strings.Contains(out, "its text is not public") || !strings.Contains(out, "body:") {
		return "", fmt.Errorf("report %s: its text is not public, so there is nothing disclosed to learn from", id)
	}
	return out, nil
}

var h1PartRE = regexp.MustCompile(`\n\[part \d+ of (\d+)(; part=\d+ has the next)?\]$`)

// h1Part strips get_report's part marker and says whether another part follows.
func h1Part(out string) (string, bool) {
	m := h1PartRE.FindStringSubmatchIndex(out)
	if m == nil {
		return out, false
	}
	return out[:m[0]], m[4] >= 0
}

// mustAtoi: id was checked numeric above.
func mustAtoi(id string) int { n, _ := strconv.Atoi(id); return n }
