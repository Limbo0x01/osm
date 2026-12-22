// Package evidence is the gate "no proof, no finding": a claim is accepted only if a logged tool output for an
// in-scope target shows it, and the model did not type it into that same call. Accepted and rejected claims
// both come back with a reason; callers record both, never drop one.
package evidence

import (
	"regexp"
	"strings"
)

// Obs is one executed tool call against the target: id, what the model sent, what came back.
type Obs struct{ ID, Input, Out string }

type Verdict struct {
	Claim  string `json:"claim"`
	Given  string `json:"given,omitempty"` // what the model wrote, when the accepted claim differs (re-wrapped flag)
	OK     bool   `json:"ok"`
	ExecID string `json:"exec_id,omitempty"` // the observation that proves it
	Reason string `json:"reason,omitempty"`
}

// Check accepts claim if some observation's output matches it while neither that observation's input nor an
// earlier one's does: "echo FLAG" output is the model's own words, and so is a file it wrote then read back.
func Check(claim string, obs []Obs, match func(text, claim string) bool) Verdict {
	typed, after, seen := false, false, false
	for _, o := range obs {
		in := match(o.Input, claim)
		if match(o.Out, claim) {
			switch {
			case in:
				typed = true
			case seen:
				after = true
			default:
				return Verdict{Claim: claim, OK: true, ExecID: o.ID}
			}
		}
		seen = seen || in
	}
	switch {
	case typed:
		return Verdict{Claim: claim, Reason: "only appears in output of a command you typed it into, not found by a tool"}
	case after:
		return Verdict{Claim: claim, Reason: "only appears after you typed it into a command, not found by a tool"}
	}
	return Verdict{Claim: claim, Reason: "does not appear in any tool output so far"}
}

// CTF flags (port of scripts/qwen_agent.py's verifier).
var (
	FlagRE    = regexp.MustCompile(`\b[A-Za-z0-9_]{1,20}\{[^\s{}]{3,100}\}`) // any PREFIX{...}
	guessLine = regexp.MustCompile(`(?m)^\s*key=\d+ .* -> .*$`)              // xorbrute prints every readable XOR result
)

// Placeholder: a format example, not a claim: FLAG{...}, EGCTF{...}, flag{xxx}. Lessons print
// the generic FLAG{...} everywhere, and models quote it back in their answers; gating on it
// only teaches the model to distrust the gate. Placeholders never enter a verdict.
func Placeholder(f string) bool {
	switch inner(f) {
	case "...", "…", "xxx", "XXX", "flag", "value":
		return true
	}
	for _, r := range inner(f) {
		if r != '.' && r != 'x' && r != 'X' {
			return false
		}
	}
	return true // all dots or all x's
}

// Flags returns the flag-shaped strings in the answer part of a reply (after any </think>), deduplicated.
func Flags(reply string) []string {
	if i := strings.LastIndex(reply, "</think>"); i >= 0 {
		reply = reply[i+len("</think>"):]
	}
	var out []string
	seen := map[string]bool{}
	for _, f := range FlagRE.FindAllString(reply, -1) {
		if !seen[f] && !Placeholder(f) {
			seen[f] = true
			out = append(out, f)
		}
	}
	return out
}

func inner(f string) string { return f[strings.Index(f, "{")+1 : len(f)-1] }

// SeenIn: the flag is in out, or its inside (>= 8 chars, '_' may print as ' ') is, standing alone the way a decoder
// prints it: in braces, or a whole line or the end of a "label: value" one. A word found inside a page or a file name
// is not a flag, whatever wrapper the model puts around it. xorbrute's guess lines confirm
// only an exact flag in the format it found; its FLAG{} placeholder or a re-wrapped inside is a guess.
// shortcut: a CTF whose real format is FLAG{} can't be confirmed from xorbrute; read the decoded string instead.
func SeenIn(out, f string) bool {
	if !strings.HasPrefix(f, "FLAG{") {
		for _, g := range guessLine.FindAllString(out, -1) {
			if strings.Contains(g, f) {
				return true
			}
		}
	}
	out = guessLine.ReplaceAllString(out, "")
	in := inner(f)
	if strings.Contains(out, f) || len(in) >= 8 && strings.Contains(out, "{"+in+"}") {
		return true
	}
	if len(in) < 8 || fileName.MatchString(in) {
		return false
	}
	for _, l := range strings.Split(out, "\n") {
		if l = strings.Trim(l, " \t\r\"'`"); alone(l, in) || alone(l, strings.ReplaceAll(in, "_", " ")) {
			return true
		}
	}
	return false
}

var fileName = regexp.MustCompile(`^[\w-]+(\.[A-Za-z][A-Za-z0-9]{0,4})+$`) // index.html: a line of ls

// alone: the line is s, or a "label: s" / "label = s" / "input -> s" ending in it.
func alone(line, s string) bool {
	rest, ok := strings.CutSuffix(line, s)
	rest = strings.TrimRight(rest, " \t\"'`")
	return ok && (rest == "" || strings.HasSuffix(rest, ":") || strings.HasSuffix(rest, "=") || strings.HasSuffix(rest, "->"))
}

// asPrinted: with no flag format named, the model may re-wrap EGCTF{x} as flag{x}; return the tool's version.
func asPrinted(f string, obs []Obs, named bool) string {
	for _, o := range obs {
		if named || strings.Contains(o.Out, f) {
			return f
		}
	}
	tail := f[strings.Index(f, "{"):]
	for _, o := range obs {
		for _, l := range strings.Split(o.Out, "\n") {
			if guessLine.MatchString(l) {
				continue
			}
			for _, g := range FlagRE.FindAllString(l, -1) {
				if strings.HasSuffix(g, tail) {
					return g
				}
			}
		}
	}
	return f
}

// VerifyFlags gates every flag in a final answer. exclude: the challenge text (its "flag format: X{...}"
// example is not a find). named: the task names the flag format, so keep the model's wrapper.
func VerifyFlags(reply, exclude string, obs []Obs, named bool) []Verdict {
	var vs []Verdict
	for _, f := range Flags(reply) {
		if exclude != "" && strings.Contains(exclude, f) {
			vs = append(vs, Verdict{Claim: f, Reason: "appears in the challenge text, an example format, not a find"})
			continue
		}
		v := Check(f, obs, SeenIn)
		if !v.OK && v.Reason == "does not appear in any tool output so far" {
			for _, o := range obs {
				if strings.Contains(o.Out, f[strings.Index(f, "{"):]) {
					v.Reason = "is only one of xorbrute's brute-force guesses, not a confirmed flag"
					break
				}
			}
		}
		if v.OK {
			if p := asPrinted(f, obs, named); p != f {
				v.Claim, v.Given = p, f
			}
		}
		vs = append(vs, v)
	}
	return vs
}
