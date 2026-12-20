package hooks

import (
	"context"
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestHookExitCodes(t *testing.T) {
	ctx := context.Background()
	h := Hooks{"before": {{Tool: "run_shell", Run: "grep -q rm && exit 1 || exit 0"}}}
	if r := h.Check(ctx, "run_shell", json.RawMessage(`{"command":"rm -rf x"}`)); !strings.Contains(r, "(exit 1)") {
		t.Fatalf("rm: %q", r)
	}
	if r := h.Check(ctx, "run_shell", json.RawMessage(`{"command":"ls"}`)); r != "" {
		t.Fatalf("ls: %q", r)
	}
	if r := h.Check(ctx, "http_request", json.RawMessage(`{"command":"rm"}`)); r != "" {
		t.Fatalf("a run_shell hook ran for http_request: %q", r)
	}
	if r := (Hooks{"before": {{Tool: "*", Run: "echo nope; exit 3"}}}).Check(ctx, "x", nil); r != "hook echo nope; exit 3: nope (exit 3)" {
		t.Fatalf("exit 3: %q", r)
	}
	if r := (Hooks{"before": {{Tool: "*", Run: "/no/such/script.sh"}}}).Check(ctx, "x", nil); r == "" {
		t.Fatal("a missing script must block")
	}
	defer func(d time.Duration) { hookTimeout = d }(hookTimeout)
	hookTimeout = time.Second
	start := time.Now()
	if r := (Hooks{"before": {{Tool: "mcp__burp__*", Run: "sleep 5"}}}).Check(ctx, "mcp__burp__send", nil); r == "" || time.Since(start) > 4*time.Second {
		t.Fatalf("timeout: %q after %v", r, time.Since(start))
	}
}

func TestAfterHookNoteAndStdin(t *testing.T) {
	run := "jq -r .output"
	if _, err := exec.LookPath("jq"); err != nil {
		run = `python3 -c 'import json,sys; print(json.load(sys.stdin)["output"])'`
	}
	h := Hooks{"after": {{Tool: "*", Run: run}}}
	if n := h.Note(context.Background(), "run_shell", json.RawMessage(`{"command":"id"}`), "uid=1000"); n != "uid=1000" {
		t.Fatalf("note %q", n)
	}
}
