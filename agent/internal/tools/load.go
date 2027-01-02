package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"osm/internal/caido"
	"osm/internal/mcp"
	"osm/internal/recon"
	"slices"
	"strings"
	"sync"
)

// Extra: the chat's loadable tools and the session's resources behind them, one per osm session. A conversation
// starts with none of their schemas: the model asks for a group with load, so the first job's prompt stays small.
// nil (one-shot) offers only the trained tools.
type Extra struct {
	Focus     string                   // Bounty or CTF: what the workspace is for; "" = anything
	Skills    string                   // folder of playbooks (human-written), <name>/SKILL.md
	Kit       func(book string) string // commands for the programs that are here and go with a playbook
	Lessons   string                   // folder of learned lessons (agent-written), same shape
	Knowledge string                   // folder of the user's own references, for the knowledge tool: .md, .txt, .jsonl
	CVEDeck   string                   // the database of the user's CVEDeck; "" = none
	ExploitDB string                   // the user's copy of Exploit-DB, a .zip; it need not be there
	Memory    string                   // notes file
	Accounts  map[string]Account       // the user's test accounts on the target
	Look      bool                     // a read-only hunt (-look): request_as without an account too
	NoWrites  bool                     // a hunt nobody watches, without -allow-changes: request_as sends nothing that changes the target (writes)
	Lab       bool                     // a task on this very machine, without accounts: no login there is anybody's, so none can be locked
	Review    bool                     // a source review (-review): only reading, and its report is what the user gets
	Headers   map[string]string        // the program's rules: headers every request carries,
	Rate      int                      // and how many requests a second it allows; 0 = no limit
	Callback  Callback                 // where a target's server can reach osm
	OneBug    bool                     // the program wants testing of an application to stop at its first bug
	Guess     bool                     // the user lets osm ask for usual addresses that nothing links to
	Done      map[string]string        // host -> its bug: with OneBug nothing goes there again, also after Resume
	OnDone    func(host, bug string)   // saves a new one
	Caido     *caido.Client            // the user's Caido; nil = not connected
	Recon     *recon.Map               // the investigation that is open (/recon, or a wish for recon); nil = none
	ReconDir  string                   // where investigations are kept; "" = no recon
	// WholeRecon: recon itself was asked for. A question about some hosts keeps the usual call limit and isn't sent back
	// to the open leads, or it grows into an investigation nobody asked for.
	WholeRecon bool
	// ReconBase stands in for every public source of recon_lookup, in tests and benchmarks: BASE/crt.sh/...
	ReconBase string
	OnAbout   func(server, about string) // saves what a server says of itself
	MCP       map[string]mcp.Server      // config.json's servers; none starts before a load asks for its tools

	HackerOne *mcp.Server // osm's own server (hackerone.go); nil = off, or the user has one of that name

	// OnCall hears of each call before it runs; what it returns hears the result. nil = nobody listens.
	OnCall func(name, args string) func(Result)
	// OnDisclosed hears of a public HackerOne report the model read with get_report, so the chat can save its lesson itself.
	OnDisclosed func(id string)

	netMu sync.Mutex
	nets  map[netip.Prefix][2]string // address ranges recon asked about: AS and holder

	mu       sync.Mutex // the two maps while a job runs: helpers load and call too
	conns    map[string]*mcp.Conn
	mcpTools map[string]mcpTool // by model name, mcp__SERVER__TOOL
}

// group: tools loaded together; blurb is what the load description says about them.
type group struct {
	name, blurb string
	tools       []string
}

var groups = []group{
	{"files", "read, edit, write, grep, glob", []string{"read", "edit", "write", "grep", "glob"}},
	{"tasks", "a step list", []string{"tasks"}},
	{"jobs", "long commands in the background, and programs you type into while they run (gdb, nc, a shell, a CTF service)", []string{"job_start", "job_send", "job_check", "job_stop"}},
	{"proofs", "prove SQL injection, command execution, template injection and file reading, XSS in a real browser, and SSRF or XXE by a callback to osm", []string{"prove_xss", "guess_xss_params", "prove_callback", "prove_injection", "xss_spots"}},
	{"nuclei", "scan with nuclei: known holes and CVEs, exposed files and panels, injection in addresses with parameters", []string{"nuclei"}},
	{"recon", "map what belongs to a target from public sources, and look at what the scope allows", []string{"recon_lookup", "recon_probe", "recon_ports", "recon_map", "recon_note"}},
	{"memory", "notes from earlier sessions", []string{"remember"}},
}

// schemas: each loadable tool's function schema (terse: it is sent with every step once loaded).
var schemas = map[string]string{
	"read":             `{"type": "function", "function": {"name": "read", "description": "Read a text file, with line numbers.", "parameters": {"type": "object", "properties": {"path": {"type": "string"}, "offset": {"type": "integer", "description": "first line, from 1"}, "limit": {"type": "integer", "description": "lines, default 200"}}, "required": ["path"]}}}`,
	"edit":             `{"type": "function", "function": {"name": "edit", "description": "Replace one exact, unique piece of text in a file.", "parameters": {"type": "object", "properties": {"path": {"type": "string"}, "old": {"type": "string"}, "new": {"type": "string"}}, "required": ["path", "old", "new"]}}}`,
	"write":            `{"type": "function", "function": {"name": "write", "description": "Create or overwrite a file.", "parameters": {"type": "object", "properties": {"path": {"type": "string"}, "content": {"type": "string"}}, "required": ["path", "content"]}}}`,
	"grep":             `{"type": "function", "function": {"name": "grep", "description": "Search text files for a regexp; prints file:line: text.", "parameters": {"type": "object", "properties": {"pattern": {"type": "string"}, "path": {"type": "string", "description": "file or folder, default the work folder"}}, "required": ["pattern"]}}}`,
	"tasks":            `{"type": "function", "function": {"name": "tasks", "description": "Replace your task list for this job (shown to the user).", "parameters": {"type": "object", "properties": {"items": {"type": "array", "items": {"type": "object", "properties": {"text": {"type": "string"}, "done": {"type": "boolean"}}, "required": ["text"]}}}, "required": ["items"]}}}`,
	"prove_xss":        `{"type": "function", "function": {"name": "prove_xss", "description": "Prove an XSS: osm opens url in a real browser as victim and sees whether your script ran. Write {{osm}} where JavaScript goes, e.g. <script>{{osm}}</script> or <img src=x onerror={{osm}}>. Reflected: {{osm}} in url. Stored: attacker first sends method inject_url body, which hold {{osm}}; url is the page the victim then opens. An XSS only counts once this says PROVEN. osm remembers each attempt in the workspace and refuses an identical repeat; again:true overrides that when something changed.", "parameters": {"type": "object", "properties": {"victim": {"type": "string", "description": "account, or anonymous"}, "url": {"type": "string"}, "attacker": {"type": "string"}, "method": {"type": "string"}, "inject_url": {"type": "string"}, "body": {"type": "string"}, "again": {"type": "boolean"}}, "required": ["victim", "url"]}}}`,
	"xss_spots":        `{"type": "function", "function": {"name": "xss_spots", "description": "Find XSS spots beyond parameters: osm probes each path segment of url, one appended segment, and the Referer, User-Agent and X-Forwarded-For headers with harmless markers (about nine requests, no payload) and names the ones that reflect, with a ready prove_xss address for path spots. Leads only: prove with prove_xss.", "parameters": {"type": "object", "properties": {"account": {"type": "string", "description": "account, or anonymous"}, "url": {"type": "string"}}, "required": ["account", "url"]}}}`,
	"guess_xss_params": `{"type": "function", "function": {"name": "guess_xss_params", "description": "Guess hidden XSS parameters on a page: osm tries the 25 names XSS most often hides in (q, search, id, lang, keyword, query, name, url...) that the address does not already show, with a harmless marker each, in about six requests. It names only the ones that reflect or change the answer, as leads to prove_xss. Use it on promising pages with no parameters of their own.", "parameters": {"type": "object", "properties": {"account": {"type": "string", "description": "account, or anonymous"}, "url": {"type": "string"}}, "required": ["account", "url"]}}}`,
	"prove_callback":   `{"type": "function", "function": {"name": "prove_callback", "description": "Prove that the target's server fetches an address you give it (SSRF, XXE): osm sends the request with its own one-time address in place of {{osm}} and waits for the call. Such a bug only counts once this says PROVEN.", "parameters": {"type": "object", "properties": {"account": {"type": "string", "description": "account, or anonymous"}, "method": {"type": "string"}, "url": {"type": "string", "description": "to try several payloads, send all at once: up to 20 urls with spaces between them, each with {{osm}}"}, "body": {"type": "string", "description": "JSON, form or XML"}}, "required": ["account", "method", "url"]}}}`,
	"prove_injection":  injectionSchema,
	"nuclei":           `{"type": "function", "function": {"name": "nuclei", "description": "Scan with nuclei's templates, in one call that waits for the end. check: site (exposed files, panels, misconfigurations, technologies; thousands of requests, once per host), inputs (SQL injection, XSS, file reads and more in the parameters of each url; quick: give the real addresses with parameters you have seen), or template tags or CVE ids with commas for a product you saw, e.g. wordpress or CVE-2021-41773. A match is a lead: confirm it yourself.", "parameters": {"type": "object", "properties": {"url": {"type": "string", "description": "one or more, with spaces between"}, "check": {"type": "string"}, "account": {"type": "string", "description": "test account to scan as; default anonymous"}}, "required": ["url", "check"]}}}`,
	"remember":         `{"type": "function", "function": {"name": "remember", "description": "Save one short note for later sessions (a fact about the target, a working payload).", "parameters": {"type": "object", "properties": {"note": {"type": "string"}}, "required": ["note"]}}}`,
	"job_start":        `{"type": "function", "function": {"name": "job_start", "description": "Start a long command (scan, brute force, server) in the background. talk true: it gets a terminal and waits for what you type with job_send.", "parameters": {"type": "object", "properties": {"command": {"type": "string"}, "talk": {"type": "boolean"}}, "required": ["command"]}}}`,
	"job_send":         `{"type": "function", "function": {"name": "job_send", "description": "Type a line into a job started with talk and get what it answers. \\u0003 alone is Ctrl-C. For raw bytes write a pwntools script instead.", "parameters": {"type": "object", "properties": {"id": {"type": "integer"}, "text": {"type": "string"}, "wait": {"type": "integer", "description": "seconds to wait for an answer that takes long, 5 to 120"}}, "required": ["id", "text"]}}}`,
	"job_check":        `{"type": "function", "function": {"name": "job_check", "description": "Wait up to wait seconds (max 120) for a job, then show its status and last lines.", "parameters": {"type": "object", "properties": {"id": {"type": "integer"}, "wait": {"type": "integer"}}, "required": ["id"]}}}`,
	"job_stop":         `{"type": "function", "function": {"name": "job_stop", "description": "Stop a background job.", "parameters": {"type": "object", "properties": {"id": {"type": "integer"}}, "required": ["id"]}}}`,
	"recon_lookup":     `{"type": "function", "function": {"name": "recon_lookup", "description": "Ask a public source; the target sees nothing. source and about: owner (domain, IP or AS number: who registered it and when), asn (company name or IP: its networks), related (AS number: networks of the same organisation), ranges (AS number), dns (up to 20 names in the map; of a domain all records), certs (domain: every name in certificate logs; or an organisation's name), subdomains (domain, slow; \"acme.test subfinder\" asks that tool alone, quick), ports (IPs, a range or hosts: what Shodan saw), tenant (domain: the same Microsoft tenant is the same owner), github (domain, or a repo from the map: who names it), archive (domain or host: addresses and files that web archives saw, and what its old scripts asked for; also a list of those with parameters, for sqlmap and dalfox).", "parameters": {"type": "object", "properties": {"source": {"type": "string", "enum": ["owner", "asn", "related", "ranges", "dns", "certs", "subdomains", "ports", "tenant", "github", "archive"]}, "about": {"type": "string"}}, "required": ["source", "about"]}}}`,
	"recon_probe":      `{"type": "function", "function": {"name": "recon_probe", "description": "Look at hosts in the scope: status, title, server, kind of page (login, old, panel, default page...) and the names in their certificate. Saves screenshots for the user. This touches the target. Up to 64 addresses.", "parameters": {"type": "object", "properties": {"targets": {"type": "string", "description": "hosts, host:port, IPs or a range up to /26, with spaces between"}}, "required": ["targets"]}}}`,
	"recon_ports":      `{"type": "function", "function": {"name": "recon_ports", "description": "Scan the usual TCP ports of up to 8 hosts in the scope, then ask the open ones for product and version. This touches the target and takes minutes: only for hosts worth it.", "parameters": {"type": "object", "properties": {"targets": {"type": "string", "description": "hosts or IPv4 addresses, with spaces between"}}, "required": ["targets"]}}}`,
	"recon_map":        `{"type": "function", "function": {"name": "recon_map", "description": "What osm remembers of the target from every session: what is known, what is unclear, and the open leads, best first. about: an asset (what was tried there, concluded, proven), \"step 12\" (a whole earlier answer), or words to search for, e.g. nginx or login. ask: shared (what else has the addresses or certificates of about), same_tech (what else runs its software; without about: that of hosts with a finding), untested (live, in scope), gone.", "parameters": {"type": "object", "properties": {"about": {"type": "string"}, "ask": {"type": "string", "enum": ["shared", "same_tech", "untested", "gone"]}}, "required": []}}}`,
	"recon_note":       `{"type": "function", "function": {"name": "recon_note", "description": "Note a hypothesis (claim, and the asset it is about), or close lead id, or both in one call: verdict yes needs proof, an exact quote from an answer on that asset; no, done and drop need a reason.", "parameters": {"type": "object", "properties": {"claim": {"type": "string"}, "about": {"type": "string"}, "id": {"type": "integer"}, "verdict": {"type": "string", "enum": ["yes", "no", "done", "drop"]}, "proof": {"type": "string"}, "reason": {"type": "string"}}, "required": []}}}`,
	"glob":             `{"type": "function", "function": {"name": "glob", "description": "List files matching a pattern; ** spans folders.", "parameters": {"type": "object", "properties": {"pattern": {"type": "string"}}, "required": ["pattern"]}}}`,
}

// Groups: each loadable group's name and its tools.
func Groups() (out [][2]string) {
	for _, g := range groups {
		out = append(out, [2]string{g.name, strings.Join(g.tools, ", ")})
	}
	return out
}

func groupOf(tool string) string {
	for _, g := range groups {
		if slices.Contains(g.tools, tool) {
			return g.name
		}
	}
	return ""
}

// Preload has tools ready from the first reply on.
func (t *Tools) Preload(names ...string) { t.loaded = append(t.loaded, names...) }

func (t *Tools) Loaded(name string) bool { return slices.Contains(t.loaded, name) }

// NotLoaded: what the model sees when it calls a group's tool before loading the group; "" otherwise.
func (t *Tools) NotLoaded(name string) string {
	if g := groupOf(name); g != "" && !t.Loaded(name) {
		return fmt.Sprintf("(not loaded: load %q first)", g)
	}
	return ""
}

// loadable: what load accepts, for its description and the reply to an unknown name.
func (t *Tools) loadable() string {
	var names []string
	for _, g := range groups {
		names = append(names, g.name)
	}
	if t.Extra.HackerOne != nil {
		names = append(names, h1)
	}
	return strings.Join(names, ", ")
}

func (t *Tools) loadSchema() string {
	var parts []string
	for _, g := range groups {
		parts = append(parts, g.name+" ("+g.blurb+")")
	}
	if t.Extra.HackerOne != nil {
		parts = append(parts, h1+" ("+h1Blurb+")")
	}
	sk, ls := t.Extra.Offered(), Skills(t.Extra.Lessons)
	lead := "Load more tools into this conversation."
	if len(sk)+len(ls) > 0 {
		lead = "Load more tools, a playbook or a learned lesson into this conversation."
	}
	if len(ls) > 0 {
		lead += " Learned lessons are past runs' verified steps for this bug kind: before brute-forcing, load the one whose description matches what you see."
	}
	mcpPart := ""
	var servers []string
	for _, n := range sortedNames(t.Extra.MCP) {
		if a := t.Extra.about(n); a != "" {
			n += ": " + a
		}
		servers = append(servers, n)
	}
	if len(t.Extra.MCP) > 0 {
		mcpPart = ` MCP tools of your servers (` + strings.Join(servers, "; ") + `): "mcp" plus words, e.g. "mcp decompile", loads those whose name or description holds every word, or several by exact name; "mcp" alone lists them.`
	}
	desc, _ := json.Marshal(lead + " Tools: " + strings.Join(parts, ", ") + "." + mcpPart + playbookList(sk, t.Extra.starters()) + lessonList(ls))
	return `{"type": "function", "function": {"name": "load", "description": ` + string(desc) +
		`, "parameters": {"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]}}}`
}

// extraSchemas: load, then each loaded tool, in load order (a new load only appends: the start stays the same).
func (t *Tools) extraSchemas() []string {
	out := append(append(t.accountSchemas(), t.caidoSchemas()...), knowledgeSchema, t.loadSchema())
	for _, n := range t.loaded {
		if s, ok := schemas[n]; ok {
			out = append(out, s)
		} else {
			out = append(out, t.Extra.mcpSchema(n))
		}
	}
	return out
}

func (t *Tools) load(ctx context.Context, name string) Result {
	name = strings.TrimSpace(name)
	if t.Extra.HackerOne != nil && (name == h1 || name == "mcp "+h1) {
		return t.loadHackerOne(ctx, name)
	}
	if w := strings.Fields(name); len(w) > 0 && w[0] == "mcp" && len(t.Extra.MCP) > 0 {
		return t.loadMCP(ctx, name, w[1:])
	}
	for _, g := range groups {
		if g.name == name {
			for _, n := range g.tools {
				if !t.Loaded(n) {
					t.loaded = append(t.loaded, n)
				}
			}
			out := "loaded " + g.name + ": " + strings.Join(g.tools, ", ")
			if g.name == "memory" {
				out += "\n" + notesText(t.Extra.Memory)
			}
			return Result{Out: out, Input: name}
		}
	}
	if text, ok := t.playbook(name); ok {
		return Result{Out: text, Input: name}
	}
	return Result{Out: fmt.Sprintf("nothing called %q. Can load: %s.%s%s", name, t.loadable(), playbookList(t.Extra.Offered(), t.Extra.starters()), lessonList(Skills(t.Extra.Lessons))), Input: name}
}
