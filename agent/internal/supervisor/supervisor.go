// Package supervisor is the small-model scaffolding around each tool call (LoopGuard, ported from
// scripts/qwen_agent.py): repeat and no-progress nudges, near-duplicate and hang guards, and hard caps on tool
// calls and tokens.
package supervisor

import (
	"bytes"
	"compress/zlib"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
)

type Supervisor struct {
	Dir                 string // the challenge dir (listed in hints)
	BlockRepeats        bool   // don't run a shell call that nearly repeats an earlier one (qwen_agent --block-repeats)
	MaxCalls, MaxTokens int    // per task, across attempts; 0 = no cap
	Blocked             int    // near-duplicates refused this attempt (they don't use up the step budget)

	calls, tokens int
	done          []string // normalized shell commands this attempt
	lastKey       string
	repeats       int
	outs          []string
}

// NewAttempt resets the per-attempt guards; the caps keep counting.
func (s *Supervisor) NewAttempt() {
	s.done, s.lastKey, s.repeats, s.outs, s.Blocked = nil, "", 0, nil, 0
}

// NewJob starts a fresh job (one chat message): the per-attempt state and the caps both reset.
func (s *Supervisor) NewJob() {
	s.NewAttempt()
	s.calls, s.tokens = 0, 0
}

func (s *Supervisor) Spend(tokens int) { s.tokens += tokens }

// Repeating: the same call 3 times in a row; end the attempt (the 1.7B ignores the "identical call" nudge and
// just burns the step budget).
func (s *Supervisor) Repeating() bool { return s.repeats >= 2 }

// Stop: a cap is reached, so the whole task ends; "" otherwise.
func (s *Supervisor) Stop() string {
	switch {
	case s.MaxCalls > 0 && s.calls >= s.MaxCalls:
		return fmt.Sprintf("tool-call cap (%d) reached", s.MaxCalls)
	case s.MaxTokens > 0 && s.tokens >= s.MaxTokens:
		return fmt.Sprintf("token cap (%d) reached", s.MaxTokens)
	}
	return ""
}

var (
	server = regexp.MustCompile(`\b(http-server|http\.server|SimpleHTTPServer|live-server|php\s+-S|flask\s+run|` +
		`(nc|ncat|netcat)\s+(-\w*\s+)*-\w*l|python3?\s+-m\s+http|serve\s+-|npm\s+start|node\s+server)`)
	// a lone & (not &&, 2>&1, &>); qwen_agent's `&\s*($|;|\n)` refused its own suggested "CMD 2>&1 & sleep 2; curl"
	background = regexp.MustCompile(`(^|[^&>])&([^&>]|$)|\bnohup\b|\btimeout\s`)
	findRoot   = regexp.MustCompile(`\bfind\s+/(\s|$)`)
	devnull    = regexp.MustCompile(`\s*2>\s*/dev/null`)
	headTail   = regexp.MustCompile(`\s*\|\s*(?:head|tail)(?:\s+-n?\s*\d+)?\s*($|[;|&])`)
	echoEnd    = regexp.MustCompile(`\s*;\s*echo\s*$`)
)

func command(name, args string) string {
	if name != "run_shell" {
		return ""
	}
	var a map[string]any
	json.Unmarshal([]byte(args), &a)
	c, _ := a["command"].(string)
	return c
}

// norm drops a command's cosmetic parts: output trimming (| head -5), 2>/dev/null, a trailing ; echo, spacing.
func norm(c string) string {
	c = devnull.ReplaceAllString(strings.TrimSpace(c), "")
	c = headTail.ReplaceAllString(c, "$1")
	c = echoEnd.ReplaceAllString(c, "")
	return strings.Join(strings.Fields(c), " ")
}

func (s *Supervisor) files() string {
	es, _ := os.ReadDir(s.Dir)
	var n []string
	for _, e := range es[:min(len(es), 30)] {
		n = append(n, e.Name())
	}
	return strings.Join(n, ", ")
}

// Before: a reason not to run this call (shown to the model as its output), or "" to run it.
func (s *Supervisor) Before(name, args string) string {
	if s.MaxCalls > 0 && s.calls >= s.MaxCalls {
		return "(not run: the tool-call cap for this task is reached)"
	}
	s.calls++
	c := command(name, args)
	if c == "" {
		return ""
	}
	n := norm(c)
	// only shell: a small change to a web request (?dev=1 -> ?debug=1) is usually the right next move
	dup := false
	if s.BlockRepeats && s.Blocked < 3 && len(n) >= 12 { // ls, ls -la: rerun after unzip is legitimate
		for _, d := range s.done {
			dup = dup || d == n
		}
	}
	s.done = append(s.done, n)
	switch {
	case dup: // the 1.7B ignores "try something else" after the fact; not running the call is what works
		s.Blocked++
		return fmt.Sprintf("(not run: nearly the same as your earlier call %.200s, whose output is above. Repeating it "+
			"will not help. Do something different: another tool, another file, decode or transform the output you "+
			"have, or answer if you have the flag.)", args)
	case findRoot.MatchString(c): // a whole-disk search takes minutes and never helps
		return fmt.Sprintf("(not run: find / searches the whole disk, which takes minutes. The challenge files are "+
			"all in the working directory %s: %s)", s.Dir, s.files())
	case server.MatchString(c) && !background.MatchString(c): // a foreground server never exits
		return "(not run: this starts a server that runs until killed, so the command would hang. Start it in the " +
			"background and then query it, e.g. `CMD > server.log 2>&1 & sleep 2; curl -s 127.0.0.1:PORT/`. Often no " +
			"server is needed: read or run the files directly.)"
	}
	return ""
}

// After adjusts the output the model sees: missing-file listing, repeat and no-progress nudges.
// stuck: the no-progress nudge fired.
func (s *Supervisor) After(name, args, out string) (string, bool) {
	if name == "run_shell" && strings.Contains(out, "No such file") {
		out += fmt.Sprintf("\n(files in the working directory %s: %s)", s.Dir, s.files())
	}
	var a any
	json.Unmarshal([]byte(args), &a)
	canon, _ := json.Marshal(a) // sorted keys: same call, same key
	key := name + "\x00" + string(canon)
	stuck := false
	if key == s.lastKey {
		s.repeats++
		out = "(identical to your previous call, so the result is the same; try a different approach)\n" + out
	} else {
		s.repeats = 0
		if k := len(s.outs); k >= 2 && s.outs[k-1] == out && s.outs[k-2] == out {
			stuck = true
			out = "(the last 3 commands all gave this same output: this approach is not working. Step back and " +
				"try a different technique, e.g. the forms, parameters or files you have seen)\n" + out
		}
	}
	s.lastKey = key
	s.outs = append(s.outs, out)
	return out, stuck
}

// Looping: the 1.7B sometimes degenerates into one short pattern (""""... for 2048 tokens): the last 600 chars
// compress to almost nothing.
func Looping(text string) bool {
	r := []rune(text)
	if len(r) <= 800 {
		return false
	}
	var b bytes.Buffer
	w := zlib.NewWriter(&b)
	w.Write([]byte(string(r[len(r)-600:])))
	w.Close()
	return b.Len() < 60
}
