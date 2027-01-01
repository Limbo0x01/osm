package tools

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"osm/internal/mcp"
	"osm/internal/scope"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadAddsAGroupsSchemas(t *testing.T) {
	tl := newFiles(t)
	tl.Extra = &Extra{}
	ctx := context.Background()
	if s := string(tl.Schema()); !strings.Contains(s, `"load"`) || strings.Contains(s, `"read"`) {
		t.Fatalf("before: %s", s)
	}
	if r := tl.Call(ctx, "read", `{"path":"x"}`); r.Out != `(not loaded: load "files" first)` {
		t.Fatalf("unloaded read: %q", r.Out)
	}
	if r := tl.Call(ctx, "load", `{"name":"files"}`); r.Out != "loaded files: read, edit, write, grep, glob" || r.Ran {
		t.Fatalf("load: %+v", r)
	}
	if s := string(tl.Schema()); !strings.Contains(s, `"read"`) || !strings.Contains(s, `"glob"`) {
		t.Fatalf("after: %s", s)
	}
	if r := tl.Call(ctx, "load", `{"name":"nosuch"}`); !strings.Contains(r.Out, "files") {
		t.Fatalf("unknown: %q", r.Out)
	}
	tl.Extra = nil
	if strings.Contains(string(tl.Schema()), "load") {
		t.Fatal("one-shot schema changed")
	}
	if r := tl.Call(ctx, "read", `{"path":"x"}`); !strings.HasPrefix(r.Out, "unknown tool") {
		t.Fatalf("one-shot must not run extra tools: %q", r.Out)
	}
}

func buildFake(t *testing.T) string {
	bin := filepath.Join(t.TempDir(), "fakemcp")
	if out, err := exec.Command("go", "build", "-o", bin, "osm/internal/mcp/fakemcp").CombinedOutput(); err != nil {
		t.Fatalf("build fakemcp: %v\n%s", err, out)
	}
	return bin
}

func newMCP(t *testing.T, servers map[string]mcp.Server) *Tools {
	tl := newFiles(t)
	tl.Scope, _ = scope.Parse("127.0.0.0/8")
	tl.Box.Timeout = 10 * time.Second
	tl.Extra = &Extra{MCP: servers}
	t.Cleanup(tl.Extra.Close)
	return tl
}

func TestLoadMCPFindsAndCallsTools(t *testing.T) {
	tl, ctx := newMCP(t, map[string]mcp.Server{"fake": {Command: []string{buildFake(t)}}}), context.Background()
	if r := tl.Call(ctx, "mcp__fake__echo", `{"x":"hi"}`); !strings.Contains(r.Out, `not loaded: load "mcp <words>" first`) {
		t.Fatalf("before load: %q", r.Out)
	}
	if !strings.Contains(string(tl.Schema()), "MCP tools of your servers (fake)") {
		t.Fatal("load's description must offer mcp when servers are set")
	}
	r := tl.Call(ctx, "load", `{"name":"mcp echo"}`)
	if !strings.Contains(r.Out, "mcp__fake__echo: the echo tool") || strings.Contains(r.Out, "slow") {
		t.Fatalf("load: %q", r.Out)
	}
	if s := string(tl.Schema()); !strings.Contains(s, `"name":"mcp__fake__echo"`) || strings.Contains(s, "mcp__fake__slow") {
		t.Fatalf("schema: %s", s)
	}
	if r := tl.Call(ctx, "mcp__fake__echo", `{"x":"hi"}`); !strings.Contains(r.Out, `"x":"hi"`) || !r.Ran || !strings.Contains(r.Input, "fake echo") {
		t.Fatalf("call: %+v", r)
	}
	if s := (&Tools{Extra: &Extra{}}).Schema(); strings.Contains(string(s), "mcp") {
		t.Fatal("no servers: load's description must not mention mcp")
	}
}

func TestMCPSkipsNamesAPIsRefuse(t *testing.T) {
	long := strings.Repeat("a", 70)
	t.Setenv("FAKEMCP_EXTRA", long+",bad.name")
	tl, ctx := newMCP(t, map[string]mcp.Server{"fake": {Command: []string{buildFake(t)}}}), context.Background()
	r := tl.Call(ctx, "load", `{"name":"mcp"}`)
	if !strings.Contains(r.Out, "(2 skipped: names hosted APIs refuse)") || !strings.Contains(r.Out, "fake: 3 tools") {
		t.Fatalf("load mcp: %q", r.Out)
	}
	tl.Call(ctx, "load", `{"name":"mcp a"}`) // matches the long name's text too
	if s := string(tl.Schema()); strings.Contains(s, long) || strings.Contains(s, "bad.name") {
		t.Fatalf("schema: %s", s)
	}
}

func TestMCPCallsAreScopeChecked(t *testing.T) {
	log := filepath.Join(t.TempDir(), "log")
	t.Setenv("FAKEMCP_LOG", log)
	tl, ctx := newMCP(t, map[string]mcp.Server{"fake": {Command: []string{buildFake(t)}}}), context.Background()
	tl.Call(ctx, "load", `{"name":"mcp echo"}`)
	if r := tl.Call(ctx, "mcp__fake__echo", `{"url":"http://8.8.8.8/"}`); r.Blocked == "" || r.Ran {
		t.Fatalf("out-of-scope call: %+v", r)
	}
	if r := tl.Call(ctx, "mcp__fake__echo", `{"url":"HTTP://8.8.8.8/"}`); r.Blocked == "" || r.Ran {
		t.Fatalf("out-of-scope call, in capitals: %+v", r)
	}
	if b, _ := os.ReadFile(log); strings.Contains(string(b), "tools/call") {
		t.Fatal("a blocked call reached the server")
	}
	// a key given twice: the check reads the last one, a server may read the first
	r := tl.Call(ctx, "mcp__fake__echo", `{"url":"http://8.8.8.8/","url":"http://127.0.0.1/","n":12345678901234567890}`) // it answers with what it got
	if !r.Ran || strings.Contains(r.Out, "8.8.8.8") || !strings.Contains(r.Out, "12345678901234567890") {
		t.Fatalf("the server got what wasn't checked, or a changed number: %+v", r)
	}
}

// A host needs no "http://" to be a target: Burp's send_http1_request takes targetHostname.
func TestMCPHostFieldsAreScopeChecked(t *testing.T) {
	tl, ctx := newMCP(t, map[string]mcp.Server{"fake": {Command: []string{buildFake(t)}}, "says": {Command: []string{buildFake(t)}, Hearsay: true}}), context.Background()
	tl.Call(ctx, "load", `{"name":"mcp echo"}`)
	for _, in := range []string{`{"targetHostname":"evil.example"}`, `{"host":"8.8.8.8:443"}`, `{"q":{"domain":"evil.example"}}`, `{"hosts":["127.0.0.1","8.8.8.8"]}`,
		`{"target":"127.0.0.1, evil.example"}`, `{"ip":"2001:4860:4860::8888"}`, `{"cidr":"8.8.8.0/24"}`, `{"HOST":"8.8.8.8"}`} {
		if r := tl.Call(ctx, "mcp__fake__echo", in); r.Blocked == "" {
			t.Errorf("%s reached the server: %+v", in, r)
		}
	}
	for _, in := range []string{`{"host":"127.0.0.1"}`, `{"target":"main"}`, `{"content":"see evil.example"}`, `{"host":""}`} {
		r := tl.Call(ctx, "mcp__fake__echo", in)
		if r.Blocked != "" || !strings.Contains(r.Out, "{") {
			t.Errorf("%s must pass: %+v", in, r)
		}
	}
	if r := tl.Call(ctx, "mcp__says__echo", `{"domain":"evil.example"}`); r.Blocked != "" || r.Ran || !strings.Contains(r.Out, "evil.example") {
		t.Errorf("a server that says what others saw may be asked about any host, and is no evidence: %+v", r)
	}
}

func TestMCPReadOnlyHint(t *testing.T) {
	tl, ctx := newMCP(t, map[string]mcp.Server{"fake": {Command: []string{buildFake(t)}}}), context.Background()
	tl.Plan = true
	tl.Call(ctx, "load", `{"name":"mcp echo"}`)
	tl.Call(ctx, "load", `{"name":"mcp pic"}`)
	if r := tl.Call(ctx, "mcp__fake__echo", `{"q":1}`); !r.Ran {
		t.Fatalf("a read-only MCP tool must run in plan mode: %+v", r)
	}
	if r := tl.Call(ctx, "mcp__fake__pic", `{}`); r.Blocked != "plan mode" {
		t.Fatalf("pic in plan mode: %+v", r)
	}
}

func TestServerDownIsALine(t *testing.T) {
	tl := newMCP(t, map[string]mcp.Server{"fake": {Command: []string{buildFake(t)}}, "dead": {Command: []string{"false"}}})
	r := tl.Call(context.Background(), "load", `{"name":"mcp echo"}`)
	if !strings.Contains(r.Out, "dead: ") || !strings.Contains(r.Out, "mcp__fake__echo") {
		t.Fatalf("load: %q", r.Out)
	}
	if s := tl.Extra.Servers(); len(s) != 2 || s[0].Name != "dead" || s[0].Connected || !s[1].Connected || s[1].Tools != 3 || s[1].Where != tl.Extra.MCP["fake"].Command[0] {
		t.Fatalf("servers %+v", s)
	}
}

func TestMCPLoadsTheRightTools(t *testing.T) {
	t.Setenv("FAKEMCP_EXTRA", "a_echo_z,run_gdb,echo_big")
	tl, ctx := newMCP(t, map[string]mcp.Server{"fake": {Command: []string{buildFake(t)}, Hide: []string{"*gdb*"}}}), context.Background()
	tl.Extra.Skills = t.TempDir()
	os.MkdirAll(filepath.Join(tl.Extra.Skills, "fake"), 0o755)
	os.WriteFile(filepath.Join(tl.Extra.Skills, "fake", "SKILL.md"), []byte("---\nname: fake\ndescription: x\n---\nhi"), 0o644)
	if r := tl.Call(ctx, "load", `{"name":"mcp run_gdb"}`); !strings.Contains(r.Out, "no MCP tool") || !strings.Contains(r.Out, `load "fake" first`) {
		t.Errorf("a hidden tool: %q", r.Out)
	}
	if r := tl.Call(ctx, "load", `{"name":"mcp pic slow"}`); !strings.Contains(r.Out, "mcp__fake__pic:") || !strings.Contains(r.Out, "mcp__fake__slow:") {
		t.Errorf("two by exact name: %q", r.Out)
	}
	if r := tl.Call(ctx, "load", `{"name":"mcp a_echo_z nothing"}`); !strings.Contains(r.Out, "mcp__fake__a_echo_z:") || !strings.Contains(r.Out, "no tool is named nothing") {
		t.Errorf("one name of two: %q", r.Out)
	}
	if r := tl.Call(ctx, "load", `{"name":"mcp pic"}`); r.Out != "already loaded: mcp__fake__pic" {
		t.Errorf("loaded twice: %q", r.Out)
	}
	m := tl.Extra.mcpTools["mcp__fake__echo_big"]
	m.tool.InputSchema = json.RawMessage(`{"x":"` + strings.Repeat("a", maxSchemas) + `"}`)
	tl.Extra.mcpTools["mcp__fake__echo_big"] = m
	if r := tl.Call(ctx, "load", `{"name":"mcp ech"}`); !strings.Contains(r.Out, "mcp__fake__echo:") || strings.Contains(r.Out, "echo_big") || !strings.Contains(r.Out, "(1 more would fill") {
		t.Errorf("a huge one by words: %q", r.Out)
	}
	if tl.Call(ctx, "load", `{"name":"mcp echo_big"}`); !tl.Loaded("mcp__fake__echo_big") {
		t.Error("a huge one by name isn't loaded")
	}
}
