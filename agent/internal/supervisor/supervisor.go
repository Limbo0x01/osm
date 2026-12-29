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
	Dir                 string        // the challenge dir (listed in hints)
	BlockRepeats        bool          // don't run a shell call that nearly repeats an earlier one (qwen_agent --block-repeats)
	MaxCalls, MaxTokens int           // per task, across attempts; 0 = no cap
	Blocked             int           // near-duplicates refused this attempt (they don't use up the step budget)
	Lessons             []string      // learned lessons as "name: description" in ~/.osm/lessons (one discovery nudge per job)
	Lists               func() string // the folder with word lists here, "" without one: what most whole-disk searches are after

	closing       bool // only a report is still due: no call runs, no cap ends it
	calls, tokens int
	done          []string // normalized shell commands this attempt
	lastKey       string
	lastOut       string // what it gave: a second look may give something new
	repeats       int
	outs          []string
	seen          map[string]string // fetch/read key -> first output, for the same-target nudge
	hinted        bool              // the learned-lessons discovery nudge fired this job
}

// NewAttempt resets the per-attempt guards; the caps keep counting.
func (s *Supervisor) NewAttempt() {
	s.done, s.lastKey, s.repeats, s.outs, s.Blocked = nil, "", 0, nil, 0
	s.seen = map[string]string{}
}

// NewJob starts a fresh job (one chat message): the per-attempt state and the caps both reset.
func (s *Supervisor) NewJob() {
	s.NewAttempt()
	s.calls, s.tokens = 0, 0
	s.hinted, s.closing = false, false
}

// Close leaves room for one last reply after a cap: every call is refused.
func (s *Supervisor) Close() {
	s.NewAttempt()
	s.closing = true
}

// CallsLeft before the cap; a large number without one.
func (s *Supervisor) CallsLeft() int {
	if s.MaxCalls == 0 {
		return 1 << 30
	}
	return s.MaxCalls - s.calls
}

func (s *Supervisor) Spend(tokens int) { s.tokens += tokens }

// Repeating: the same call 3 times in a row; end the attempt (the 1.7B ignores the "identical call" nudge and
// just burns the step budget).
func (s *Supervisor) Repeating() bool { return s.repeats >= 2 }

// Stop: a cap is reached, so the whole task ends; "" otherwise.
func (s *Supervisor) Stop() string {
	switch {
	case s.closing:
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
	// shortcut: quotes read flat, so a local bash -c 'find / ...' gets through; it ends at the time limit
	quoted   = regexp.MustCompile(`'[^']*'|"(?:\\.|[^"\\])*"`)
	devnull  = regexp.MustCompile(`\s*2>\s*/dev/null`)
	headTail = regexp.MustCompile(`\s*\|\s*(?:head|tail)(?:\s+-n?\s*\d+)?\s*($|[;|&])`)
	echoEnd  = regexp.MustCompile(`\s*;\s*echo\s*$`)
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
	note := name == "recon_note" // it asks nobody anything, and closing leads must not cost the work on others
	if s.closing || s.MaxCalls > 0 && s.calls >= s.MaxCalls && !note {
		return "(not run: the tool-call cap for this task is reached)"
	}
	if !note {
		s.calls++
	}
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
	case findRoot.MatchString(quoted.ReplaceAllString(c, "''")) && !strings.Contains(c, "-maxdepth"): // takes minutes and never helps; in quotes it is a payload that searches the target
		lists := ""
		if s.Lists != nil {
			if at := s.Lists(); at != "" {
				lists = " Word lists are in " + at + "."
			}
		}
		return fmt.Sprintf("(not run: find / searches the whole disk, which takes minutes. The files of this task are "+
			"in the working directory %s: %s.%s For something else name its folder, e.g. find /etc, or add -maxdepth 3)", s.Dir, s.files(), lists)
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
	if name == "job_check" { // meant to be repeated while a long job runs; the call cap still holds
		return out, false
	}
	if name == "run_shell" && strings.Contains(out, "No such file") {
		out += fmt.Sprintf("\n(files in the working directory %s: %s)", s.Dir, s.files())
	}
	if !s.hinted && len(s.Lessons) > 0 && name != "load" { // file jobs start with read/grep too
		s.hinted = true
		list := s.Lessons
		if len(list) > 12 { // a long list buries the fit: first 12 by name, the rest in load "playbooks"
			list = append(append([]string{}, s.Lessons[:12]...), fmt.Sprintf("+ %d more", len(s.Lessons)-12))
		}
		out += "\n(learned lessons: " + strings.Join(list, " · ") +
			" — load one when the signs match: it is a past run's verified steps)"
	}
	var a any
	json.Unmarshal([]byte(args), &a)
	canon, _ := json.Marshal(a) // sorted keys: same call, same key
	key, raw := name+"\x00"+string(canon), out
	stuck := false
	if key == s.lastKey && (name != "job_send" || out == s.lastOut) { // "next" in a debugger goes on each time
		s.repeats++
		if out == s.lastOut {
			out = "(identical to your previous call, so the result is the same; try a different approach)\n" + out
		}
	} else {
		s.repeats = 0
		if k := len(s.outs); k >= 2 && name != "recon_note" && s.outs[k-1] == out && s.outs[k-2] == out {
			stuck = true
			out = "(the last 3 commands all gave this same output: this approach is not working. Step back and " +
				"try a different technique, e.g. the forms, parameters or files you have seen)\n" + out
		}
	}
	s.lastKey, s.lastOut = key, raw
	if name != "recon_note" { // "closed" three times is no sign of being stuck
		s.outs = append(s.outs, out)
	}
	if k, ok := fetchKey(name, args); ok { // same target fetched again, byte-identical: the model is re-reading, not re-checking
		if prev, seen := s.seen[k]; seen && prev == out {
			first := strings.SplitN(out, "\n", 2)[0]
			if len(first) > 120 {
				first = first[:120] + "…"
			}
			out = "(same target, same result as an earlier call above (" + first + "): the answer is already in your context. " +
				"Decode or parse it, or move to a different target.)\n" + out
		} else {
			if s.seen == nil {
				s.seen = map[string]string{}
			}
			s.seen[k] = out
		}
	}
	return out, stuck
}

// fetchKey names a call by the thing it fetches: "fetch GET http://host/x" for http_request and single-curl
// shells, "read path" for the read tool. ok=false for everything else (multi-stage pipelines, other tools).
func fetchKey(name, args string) (string, bool) {
	var a map[string]any
	if json.Unmarshal([]byte(args), &a) != nil {
		return "", false
	}
	str := func(k string) string {
		if v, ok := a[k].(string); ok {
			return v
		}
		return ""
	}
	switch name {
	case "http_request":
		m := strings.ToUpper(str("method"))
		if m == "" {
			m = "GET"
		}
		if u := str("url"); u != "" {
			return strings.TrimSpace("fetch " + m + " " + u + " " + str("body")), true
		}
	case "read":
		if p := str("path"); p != "" {
			return "read " + p, true
		}
	case "run_shell":
		if u, m, ok := shellFetch(str("command")); ok {
			if c := str("command"); sends.MatchString(c) { // another payload, header or cookie is another test
				u += " " + norm(c)
			}
			return "fetch " + m + " " + u, true
		}
	}
	return "", false
}

// sends: a curl or wget flag that puts data, a header, a cookie or credentials in the request.
var sends = regexp.MustCompile(`\s(-[sSikLvfgGIlqO]*[dFHbuAeT]|--(data|form|json|header|cookie|user|referer|post|body|upload)\S*)`)

// takesNext: a short-flag cluster eats the next argument only when a value-taking flag sits in last
// position (-so eats the next arg; -sXPOST has its value glued on after X, so nothing is eaten).
func takesNext(f string) bool {
	const valueFlags = "odHbcAumwFTeKzYX" // curl: -o -d -H -b -c -A -u -m -w -F -T -E -K -z -Y -X
	for i := 1; i < len(f); i++ {
		if strings.IndexByte(valueFlags, f[i]) >= 0 {
			return i == len(f)-1
		}
	}
	return false
}

// shellFetch finds the one curl/wget URL of a command (one pipeline stage, one URL); the rest is not a fetch.
func shellFetch(c string) (url, method string, ok bool) {
	stages := strings.FieldsFunc(c, func(r rune) bool { return strings.ContainsRune(";|&", r) })
	var found []string
	m := "GET"
	for _, st := range stages {
		f := strings.Fields(st)
		if len(f) == 0 || (f[0] != "curl" && f[0] != "wget") {
			continue
		}
		for i := 1; i < len(f); i++ {
			switch {
			case f[i] == "-X" || f[i] == "--request":
				if i+1 < len(f) {
					m = strings.ToUpper(f[i+1])
					i++
				}
			case strings.HasPrefix(f[i], "-X") && len(f[i]) > 2: // -XPOST
				m = strings.ToUpper(f[i][2:])
			case strings.HasPrefix(f[i], "-") && !strings.HasPrefix(f[i], "--"):
				if j := strings.IndexByte(f[i][1:], 'X'); j >= 0 && j+1 < len(f[i])-1 {
					m = strings.ToUpper(f[i][j+2:]) // -sXPOST: method glued after the X
				}
				if takesNext(f[i]) { // a value-taking flag in last position eats the next arg
					i++
				}
			case strings.HasPrefix(f[i], "--") && !strings.Contains(f[i], "=") &&
				strings.HasPrefix(f[i], "--output"), strings.HasPrefix(f[i], "--data"), strings.HasPrefix(f[i], "--header"),
				strings.HasPrefix(f[i], "--user"), strings.HasPrefix(f[i], "--max-time"):
				i++
			default:
				if !strings.HasPrefix(f[i], "-") { // a positional arg: the URL
					found = append(found, f[i])
				}
			}
		}
	}
	if len(found) != 1 {
		return "", "", false
	}
	return found[0], m, true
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
