// Package hooks runs the user's own scripts around tool calls: a before hook can block a call, an after hook's
// output is added to what the model sees. They run unjailed in osm's folder: they are the user's code, not the model's.
package hooks

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"path"
	"strings"
	"syscall"
	"time"
)

type Hook struct {
	Tool string `json:"tool"` // a path.Match pattern: run_shell, *, mcp__burp__*
	Run  string `json:"run"`  // a bash command
}

// Hooks: "before" and "after" lists.
type Hooks map[string][]Hook

var hookTimeout = 30 * time.Second

const maxOut = 2000

// Check runs the before hooks that match tool and returns why the call is blocked, or "" to run it.
func (h Hooks) Check(ctx context.Context, tool string, input json.RawMessage) string {
	for _, k := range h["before"] {
		if ok, _ := path.Match(k.Tool, tool); !ok {
			continue
		}
		out, code, err := run(ctx, k.Run, tool, input, nil)
		if code == 0 && err == nil {
			continue
		}
		why := "hook " + k.Run + ":"
		if out != "" {
			why += " " + out
		}
		if err != nil {
			return why + " (" + err.Error() + ")"
		}
		return why + fmt.Sprintf(" (exit %d)", code)
	}
	return ""
}

// Note runs the after hooks that match tool and returns what they printed.
func (h Hooks) Note(ctx context.Context, tool string, input json.RawMessage, output string) string {
	var notes []string
	for _, k := range h["after"] {
		if ok, _ := path.Match(k.Tool, tool); ok {
			if out, _, _ := run(ctx, k.Run, tool, input, &output); out != "" {
				notes = append(notes, out)
			}
		}
	}
	return strings.Join(notes, "\n")
}

// run sends the call as JSON on stdin; err is set only when the hook could not finish (timeout, ctx).
func run(ctx context.Context, script, tool string, input json.RawMessage, output *string) (string, int, error) {
	if !json.Valid(input) { // the model's raw arguments: send them as a string
		input, _ = json.Marshal(string(input))
	}
	msg := map[string]any{"tool": tool, "input": input}
	if output != nil {
		msg["output"] = *output
	}
	stdin, _ := json.Marshal(msg)
	ctx, cancel := context.WithTimeout(ctx, hookTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", "-c", script)
	cmd.Stdin = bytes.NewReader(stdin)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} // a timeout kills the whole script, not just bash
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = time.Second
	runErr := cmd.Run()
	text := []rune(strings.TrimSpace(strings.ToValidUTF8(out.String(), "\uFFFD")))
	s := string(text[:min(len(text), maxOut)])
	switch {
	case ctx.Err() == context.DeadlineExceeded:
		return s, -1, fmt.Errorf("timed out after %s", hookTimeout)
	case ctx.Err() != nil:
		return s, -1, ctx.Err()
	case cmd.ProcessState == nil:
		return s, -1, runErr
	}
	return s, cmd.ProcessState.ExitCode(), nil
}
