package tools

import (
	"cmp"
	"context"
	_ "embed"
	"maps"
	"os"
	"os/exec"
	"regexp"
	"slices"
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
