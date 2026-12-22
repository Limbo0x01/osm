package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"osm/internal/mcp"
)

// MCP servers' tools, loaded by words ("mcp decompile"): nothing starts before that load, and only the matching
// tools' schemas are sent. Servers run outside the jail (Burp and IDA need the host); every URL in a call's
// arguments is scope-checked, and only tools marked readOnlyHint count as read-only.

type mcpTool struct {
	server string
	tool   mcp.Tool
}

var (
	apiName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`) // what hosted APIs accept as a function name
	urlRE   = regexp.MustCompile(`https?://[^\s"'<>]+`)
)

type ServerInfo struct {
	Name, Where string
	Connected   bool
	Tools       int
}

func (x *Extra) Servers() []ServerInfo {
	conns := map[string]*mcp.Conn{}
	if x.mu.TryLock() { // a job is connecting to them: not connected yet
		defer x.mu.Unlock()
		conns = x.conns
	}
	var out []ServerInfo
	for _, n := range sortedNames(x.MCP) {
		s := ServerInfo{Name: n, Where: x.MCP[n].URL}
		if s.Where == "" {
			s.Where = strings.Join(x.MCP[n].Command, " ")
		}
		if c := conns[n]; c != nil {
			s.Connected, s.Tools = true, len(c.Tools)
		}
		out = append(out, s)
	}
	return out
}

// AddServer saves a server under name, dropping a connection made to an older entry of that name.
func (x *Extra) AddServer(name string, s mcp.Server) {
	if x.MCP == nil {
		x.MCP = map[string]mcp.Server{}
	}
	x.MCP[name] = s
	x.disconnect(name)
}

func (x *Extra) disconnect(name string) {
	if c := x.conns[name]; c != nil {
		c.Close()
		delete(x.conns, name)
	}
	for k, m := range x.mcpTools {
		if m.server == name {
			delete(x.mcpTools, k)
		}
	}
}

// Close stops every server osm started.
func (x *Extra) Close() {
	for n := range x.conns {
		x.disconnect(n)
	}
}

func sortedNames[V any](m map[string]V) []string {
	var n []string
	for k := range m {
		n = append(n, k)
	}
	slices.Sort(n)
	return n
}

// connectAll reaches the servers not connected yet; each failure is one line, the others go on.
func (x *Extra) connectAll(ctx context.Context) []string {
	var fails []string
	for _, n := range sortedNames(x.MCP) {
		if x.conns[n] != nil {
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		c, err := mcp.Connect(cctx, x.MCP[n])
		cancel()
		if err != nil {
			fails = append(fails, n+": "+err.Error())
			continue
		}
		if x.conns == nil {
			x.conns, x.mcpTools = map[string]*mcp.Conn{}, map[string]mcpTool{}
		}
		x.conns[n] = c
		for _, tl := range c.Tools {
			x.mcpTools["mcp__"+n+"__"+tl.Name] = mcpTool{n, tl}
		}
	}
	return fails
}

func cut(s string, n int) string {
	if r := []rune(strings.TrimSpace(s)); len(r) > n {
		return string(r[:n]) + "…"
	}
	return strings.TrimSpace(s)
}

func skippedNote(n int) string {
	if n == 0 {
		return ""
	}
	return fmt.Sprintf("(%d skipped: names hosted APIs refuse)", n)
}

// loadMCP: with no words, the servers and their tools' names; else up to 8 not-loaded tools whose name or
// description holds every word.
func (t *Tools) loadMCP(ctx context.Context, in string, words []string) Result {
	x := t.Extra
	x.mu.Lock()
	defer x.mu.Unlock()
	lines := x.connectAll(ctx)
	if len(words) == 0 {
		skipped := 0
		for _, n := range sortedNames(x.MCP) {
			c := x.conns[n]
			if c == nil {
				continue
			}
			var names []string
			for _, tl := range c.Tools {
				if apiName.MatchString("mcp__" + n + "__" + tl.Name) {
					names = append(names, tl.Name)
				} else {
					skipped++
				}
			}
			lines = append(lines, fmt.Sprintf("%s: %d tools: %s", n, len(names), strings.Join(names, ", ")))
		}
		lines = append(lines, skippedNote(skipped), `load "mcp WORDS" loads the tools whose name or description holds every word`)
		return Result{Out: strings.TrimSpace(strings.Join(slices.DeleteFunc(lines, func(s string) bool { return s == "" }), "\n")), Input: in}
	}
	var match []string
	skipped := 0
	for name, m := range x.mcpTools {
		text := strings.ToLower(m.tool.Name + " " + m.tool.Description)
		if t.Loaded(name) || slices.ContainsFunc(words, func(w string) bool { return !strings.Contains(text, strings.ToLower(w)) }) {
			continue
		}
		if !apiName.MatchString(name) {
			skipped++
			continue
		}
		match = append(match, name)
	}
	slices.Sort(match)
	if len(match) > 8 {
		lines = append(lines, fmt.Sprintf("(%d more match: add a word)", len(match)-8))
		match = match[:8]
	}
	for _, name := range match {
		t.loaded = append(t.loaded, name)
		lines = append(lines, name+": "+cut(x.mcpTools[name].tool.Description, 100))
	}
	if len(match) == 0 {
		lines = append(lines, fmt.Sprintf("no MCP tool not loaded yet holds all of %q; load \"mcp\" lists them", strings.Join(words, " ")))
	}
	if n := skippedNote(skipped); n != "" {
		lines = append(lines, n)
	}
	return Result{Out: strings.Join(lines, "\n"), Input: in}
}

func (x *Extra) mcpSchema(name string) string {
	x.mu.Lock()
	m := x.mcpTools[name]
	x.mu.Unlock()
	params := m.tool.InputSchema
	if len(params) == 0 || string(params) == "null" {
		params = json.RawMessage(`{"type":"object"}`)
	}
	b, _ := json.Marshal(map[string]any{"type": "function", "function": map[string]any{
		"name": name, "description": cut(m.tool.Description, 300), "parameters": params}})
	return string(b)
}

// strs: every string in a JSON value, decoded (so an escaped "http:\/\/" is seen as a URL too).
func strs(v any, out []string) []string {
	switch v := v.(type) {
	case string:
		out = append(out, v)
	case []any:
		for _, e := range v {
			out = strs(e, out)
		}
	case map[string]any:
		for k, e := range v {
			out = strs(e, append(out, k))
		}
	}
	return out
}

func (t *Tools) callMCP(ctx context.Context, name string, args map[string]any, raw string) Result {
	t.Extra.mu.Lock()
	m, ok := t.Extra.mcpTools[name]
	conn := t.Extra.conns[m.server]
	t.Extra.mu.Unlock()
	if !ok || !t.Loaded(name) {
		return Result{Out: `(not loaded: load "mcp <words>" first)`, Input: raw}
	}
	in := m.server + " " + m.tool.Name + " " + raw
	// shortcut: only URLs are checked, not a bare host field; check host/target/domain fields if a server needs it
	for _, s := range strs(args, nil) {
		for _, u := range urlRE.FindAllString(s, -1) {
			if err := t.Scope.CheckURL(u); err != nil {
				return t.scopeBlocked(in, err)
			}
		}
	}
	if r, ok := t.allowed(ctx, name, in); !ok {
		return r
	}
	if conn == nil {
		return Result{Out: `(` + m.server + ` is not connected: load "mcp" again)`, Input: in}
	}
	if t.Box.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, t.Box.Timeout)
		defer cancel()
	}
	out, err := conn.Call(ctx, m.tool.Name, json.RawMessage(raw))
	if err != nil {
		return Result{Out: "(mcp error: " + err.Error() + ")", Input: in}
	}
	return Result{Out: t.Box.Limit(out, 0), Input: in, Ran: true}
}
