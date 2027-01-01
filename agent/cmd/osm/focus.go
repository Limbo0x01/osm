package main

import (
	"cmp"
	"fmt"
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"osm/internal/config"
	"osm/internal/mcp"
	"osm/internal/term"
	"osm/internal/tools"
)

// platforms: who manages a bug bounty program. ref: what /scope import calls it, for those whose public programs osm can
// read. how: what the agent has to know there, beyond what playbook report-writing says.
var platforms = []struct{ name, ref, how string }{
	{selfManaged, "", "The company runs its program itself: the rules and the address for reports are on its security page or in /.well-known/security.txt. Nobody in between checks a report, so it has to explain itself."},
	{"HackerOne", "hackerone", ""},
	{"Bugcrowd", "bugcrowd", ""},
	{"Intigriti", "intigriti", ""},
	{"YesWeHack", "yeswehack", ""},
	{"Synack", "", "A vetted team with its own rules: its targets are tested through its own gateway only."},
	{"Immunefi", "", web3 + " Its own severity list counts, and a report needs a working proof of concept."},
	{"HackenProof", "", ""},
	{"Open Bug Bounty", "", "It takes only bugs that show without intrusive tests, such as XSS and open redirects: no SQL injection, no scans."},
	{"Cantina", "", web3},
	{"Sherlock", "", web3},
	{"Standoff 365", "", ""},
	{"Yogosha", "", ""},
	{"Inspectiv", "", ""},
	{"Zerocopter", "", ""},
	{"Bug Bounty Switzerland", "", ""},
	{"GObugfree", "", ""},
	{"Hackrate", "", ""},
	{"BugBase", "", ""},
}

const (
	selfManaged = "Self-managed"
	web3        = "Mostly smart contracts: playbook smart-contracts. Try exploits on a local fork, never on a live chain."
)

// forFocus: the MCP servers that go with each use, by their preset's name.
var forFocus = map[string][]string{tools.Bounty: {"burp", "programs", "shodan"}, tools.CTF: {"rea", "burp", "virustotal"}}

// elsewhere: the commands that lists leave out, because they are for the other use. Typed, they work.
var elsewhere = map[string][]string{tools.Bounty: {"/ctf", "/ctf-tools"}, tools.CTF: {"/fast-hunt", "/recon", "/rules", "/accounts", "/report"}}

func commandsFor(focus string) []term.Item {
	return slices.DeleteFunc(slices.Clone(commands), func(it term.Item) bool { return slices.Contains(elsewhere[focus], it.Label) })
}

func focusName(focus string) string {
	return map[string]string{tools.Bounty: "bug bounty", tools.CTF: "CTF"}[focus]
}

// about: what the open workspace is for, and who manages its program.
func about(cfg *config.Config) string {
	s := focusName(cfg.Focus())
	if cfg.Focus() == tools.Bounty && cfg.Platform != "" {
		s += ", " + cfg.Platform
	}
	return s
}

// focusNote tells the agent what the workspace is for, and how such work is done.
func focusNote(cfg *config.Config) string {
	switch cfg.Focus() {
	case tools.CTF:
		return "\n\nThis workspace is for CTF challenges: the goal is the flag.\n" +
			"- Look first: the files (file, strings, the source) or the service. Then load the playbook of the category (ctf-web, ctf-pwn, ctf-reverse, ctf-crypto, ctf-forensics, ctf-misc, ctf-osint, ctf-malware, ctf-ai-ml), or solve-challenge when it is unclear. A web challenge also has one for its kind of bug, such as sql-injection or ssti.\n" +
			"- To type into a service or a program while it runs: job_start with talk true, then job_send.\n" +
			"- Give the flag as an output showed it, and never guess one. Stuck: name what you ruled out, then try the next idea.\n" +
			"- No bug reports, and no research on who owns the server."
	case tools.Bounty:
		note := "\n\nThis workspace is for bug bounty: the goal is bugs that the program accepts, proven by osm.\n" +
			"- Keep to the scope and the program's rules. Asked for a hunt without more: playbook hunt-plan, then one part of the target and one kind of bug at a time, each with its playbook.\n" +
			"- Prove with prove_injection, prove_xss or prove_callback; access bugs need two test accounts (/accounts). Then playbook finding-check, and the user gets /report.\n" +
			"- Show impact with the least data. Don't look for flags."
		if cfg.Platform != "" {
			note += "\n- Who manages the program: " + cfg.Platform + "."
			for _, p := range platforms {
				if p.name == cfg.Platform && p.how != "" {
					note += " " + p.how
				}
			}
		}
		return note
	}
	return ""
}

// servers: the user's MCP servers and osm's own for HackerOne, without those a CTF has no use for.
func servers(cfg *config.Config) (map[string]mcp.Server, *mcp.Server) {
	theirs, h1 := tools.Servers(cfg.MCP)
	if cfg.Focus() == tools.CTF {
		delete(theirs, "programs")
		h1 = nil
	}
	return theirs, h1
}

// chooseFocus asks what to work on. false: the user left.
func (c *chat) chooseFocus() (string, bool) {
	now := c.cfg.Focus()
	pick := c.pick(&term.List{Title: "What are you working on?", Items: []term.Item{
		{Label: "Bug bounty", Value: tools.Bounty, Detail: "programs, scope, proven bugs, reports", Now: now == tools.Bounty},
		{Label: "CTF", Value: tools.CTF, Detail: "challenges and flags", Now: now == tools.CTF}}})
	if pick == nil {
		return "", false
	}
	return pick.Value, true
}

// choosePlatform asks who manages the program. false: the user left.
func (c *chat) choosePlatform() (string, bool) {
	var items []term.Item
	for _, p := range platforms {
		it := term.Item{Label: p.name, Value: p.name}
		if p.ref != "" {
			it.Detail = "osm can read a public program's scope"
		}
		items = append(items, it)
	}
	items = append(items, term.Item{Label: "Other"})
	for {
		pick := c.pick(&term.List{Title: "Who manages the program?", Note: "type to search", Items: items})
		if pick == nil || pick.Value != "" {
			return value(pick), pick != nil
		}
		if name, ok := c.ask("its name: ", false); ok && name != "" {
			return plain(name, 60), true
		}
	}
}

func value(it *term.Item) string {
	if it == nil {
		return ""
	}
	return it.Value
}

// setup changes what the open workspace is for, and who manages its program.
func (c *chat) setup() {
	name := c.cfg.Open()
	if name == "" {
		c.say(term.Red, "no workspace is open: /workspace new NAME")
		return
	}
	focus, ok := c.chooseFocus()
	platform := ""
	if ok && focus == tools.Bounty {
		platform, ok = c.choosePlatform()
	}
	if !ok {
		c.say(term.Dim, "nothing changed")
		return
	}
	c.save(func(f *config.Config) { f.Kind, f.Platform = focus, platform })
	if err := c.openWorkspace(name); err != nil {
		c.say(term.Red, err.Error())
		return
	}
	c.getReady()
}

// getReady follows a new workspace: the program's scope, then what the agent has for this kind of work.
func (c *chat) getReady() {
	for _, p := range platforms {
		if c.cfg.Focus() != tools.Bounty || p.name != c.cfg.Platform || p.ref == "" {
			continue
		}
		ref, ok := c.ask("the program's name or address at "+p.name+", to read its public scope (Enter: later): ", false)
		if !ok || ref == "" {
			break
		}
		if !strings.Contains(ref, "://") {
			ref = p.ref + ":" + ref
		}
		c.scopeImport(ref)
	}
	if c.cfg.Scope == config.Default().Scope {
		hint := "/scope *.acme.com acme.com says what else"
		if c.cfg.Focus() == tools.CTF {
			hint = "/scope chal.event.com says where the challenges run"
		}
		c.say(term.Dim, "It may touch only this machine so far: "+hint)
	}
	c.equip()
}

// equip shows what is ready for the workspace's kind of work, and adds the MCP servers that go with it after a yes.
func (c *chat) equip() {
	focus, all := c.cfg.Focus(), len(tools.Skills(c.extra.Skills))
	c.say(term.Bold, "Ready for "+about(c.cfg))
	if all == 0 {
		c.say(term.Yellow, "  playbooks    none: agent/setup.sh installs them")
	} else {
		c.say(term.Plain, fmt.Sprintf("  playbooks    %d for this, of %d", len(c.extra.Offered()), all))
	}
	miss, get := missing(false), "/install-tools all"
	if focus == tools.CTF {
		_, small, big, _ := ctfPlan(c.o.Home, "")
		miss, get = append(small, big...), "/ctf-tools"
	}
	if len(miss) == 0 {
		c.say(term.Plain, "  programs     all here")
	} else {
		c.say(term.Yellow, fmt.Sprintf("  programs     %d missing: %s installs them (%s)", len(miss), get, term.Cut(strings.Join(miss, ", "), 60)))
	}
	var have, add, hints []string
	for _, n := range forFocus[focus] {
		s := presets[n].server()
		switch key := presets[n].key; {
		case hasKey(c.cfg.MCP, n):
			have = append(have, n)
		case s.URL != "" && !answers(s.URL):
			hints = append(hints, n+" isn't running here. Once it is: /mcp add "+n)
		case key != "" && os.Getenv(key) == "":
			hints = append(hints, n+" needs a key: export "+key+"=..., start osm again, then /mcp add "+n)
		case len(s.Command) > 0 && !onPath(s.Command[0]):
			hints = append(hints, n+" needs "+s.Command[0]+" (Node.js), then /mcp add "+n)
		default:
			add = append(add, n)
			hints = append(hints, n+": "+presets[n].note)
		}
	}
	if c.extra.HackerOne != nil {
		have = append(have, "hackerone")
	}
	c.say(term.Plain, "  MCP servers  "+cmp.Or(strings.Join(have, ", "), "none yet"))
	for _, h := range hints {
		c.say(term.Dim, "               "+h)
	}
	if len(add) == 0 {
		return
	}
	if yes, _ := c.ask("add the MCP servers "+strings.Join(add, ", ")+"? They start when a job needs them, outside the sandbox, as you. type yes: ", false); yes != "yes" {
		c.say(term.Dim, "not added. Later: /mcp add NAME")
		return
	}
	for _, n := range add {
		c.addServer(n, presets[n].server())
	}
}

// addServer saves an MCP server, for this session and the next ones.
func (c *chat) addServer(name string, s mcp.Server) {
	c.extra.AddServer(name, s)
	c.save(func(f *config.Config) {
		if f.MCP == nil {
			f.MCP = map[string]mcp.Server{}
		}
		f.MCP[name] = s
	})
	c.say(term.Dim, "saved "+name+": the agent loads its tools when a job needs them")
}

func hasKey[V any](m map[string]V, k string) bool { _, ok := m[k]; return ok }

func onPath(program string) bool { _, err := exec.LookPath(program); return err == nil }

// answers: something listens at a server's address.
func answers(url string) bool {
	_, host, _ := strings.Cut(url, "://")
	host, _, _ = strings.Cut(host, "/")
	conn, err := net.DialTimeout("tcp", host, 300*time.Millisecond)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}
