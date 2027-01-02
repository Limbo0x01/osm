package lessons

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"osm/internal/blackboard"
	"osm/internal/evidence"
	"osm/internal/model"
)

// Record: one confirmed find's evidence, as the lesson prompt sees it.
type Record struct {
	Task     string // the prompt the run started from
	Findings []evidence.Verdict
	Execs    []blackboard.Exec // Ran only, in time order
	Failed   []blackboard.Failed
	Source   string // run folder the record came from (stamped in frontmatter, not in the text)
}

// FromState builds a Record from a run's blackboard: accepted findings only, executed calls only.
func FromState(st *blackboard.State) Record {
	r := Record{Task: st.Task, Source: st.Path(), Failed: st.Failed}
	for _, v := range st.Findings {
		if v.OK {
			r.Findings = append(r.Findings, v)
		}
	}
	for _, e := range st.Execs {
		if e.Ran {
			r.Execs = append(r.Execs, e)
		}
	}
	return r
}

// Transcript renders the record redacted, newest first to a budget, then in time order (like
// the writeup evidence, so the model reads a story, not a tail).
func (r Record) Transcript(max int) string {
	cut := func(s string, n int) string {
		if rr := []rune(s); len(rr) > n {
			return string(rr[:n]) + "…"
		}
		return s
	}
	var ev []string
	used := 0
	for i := len(r.Execs) - 1; i >= 0; i-- {
		e := r.Execs[i]
		l := fmt.Sprintf("#%s %s %s -> %s", e.ID, e.Tool, cut(Redact(e.Input), 300), cut(Redact(e.Out), 1200))
		if used+len(l) > max {
			break
		}
		ev, used = append([]string{l}, ev...), used+len(l)+1
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Task: %s\n", Redact(r.Task))
	for _, f := range r.Findings {
		fmt.Fprintf(&b, "\nAccepted finding: %s (proof %s)", Redact(f.Claim), f.ExecID)
	}
	if len(r.Failed) > 0 {
		b.WriteString("\n\nBlocked / refused calls (dead ends the engine rejected):")
		for _, f := range r.Failed[len(r.Failed)-min(len(r.Failed), 10):] {
			fmt.Fprintf(&b, "\n  %s : %s", cut(Redact(f.Input), 120), cut(Redact(f.Reason), 120))
		}
	}
	b.WriteString("\n\nEvidence (tool calls, oldest first):\n" + strings.Join(ev, "\n"))
	return b.String()
}

// DraftPrompt: one request turns a record into a lesson. The template is the contract: the engine
// reads kind/description back out of the frontmatter, everything else is the model's prose.
// existing is the library's name + description list: the model picks a kind that already exists
// when the bug is the same shape, so the merge step finds it instead of duplicating it.
func DraftPrompt(r Record, existing []Meta) string {
	prompt := `Write a reusable lesson for this confirmed find, in the format below. Generalize everything:
no real hosts, IPs, tokens, cookies or values: use HOST, IP, TOKEN, VALUE, UUID, FLAG{...} and
placeholder paths. A lesson that only works on one target is useless. Keep it short: the next agent
reads it before a fresh hunt, it is not a report.

---
description: <one line: the bug kind and the shape it comes in>
learned: true
kind: <kebab-case slug, e.g. idor-numeric-ids>
---

# <same slug as kind>

## Signs
what in the app pointed at this bug first (2-5 bullets, observable, no conclusions)

## Steps
the calls that worked, in order, generalized: requests as METHOD HOST/path with parameters
named, not values. Number them, one line each, only what mattered.

## Dead ends
what did NOT work and is worth skipping next time (from the blocked calls and the misses above)

## Proof
what output proved it real, and how to tell a real hit from a false positive

`
	if len(existing) > 0 {
		prompt += "Existing lessons in the library (name: description):\n"
		for _, m := range existing {
			prompt += "  " + m.Name + ": " + m.Desc + "\n"
		}
		prompt += "Pick the kind of an existing lesson when this run is the same shape: it merges into " +
			"that file instead of duplicating it. Only coin a new kind for a genuinely new shape.\n\n"
	}
	return prompt + "Evidence from the run:\n\n" + r.Transcript(9000)
}

// MergePrompt: a lesson for this kind already exists. Fold the new run into it: keep both
// techniques, merge the dead ends, one file out.
func MergePrompt(existing, draft string) string {
	return "Merge these two lessons for the same kind of bug into one, keeping the same format " +
		"(frontmatter, # slug, Signs / Steps / Dead ends / Proof). Keep every technique from both, " +
		"dedupe the dead ends, generalize all values (HOST, TOKEN, VALUE, UUID). One file out, no commentary:\n\n" +
		"EXISTING LESSON:\n" + existing + "\n\nNEW RUN LESSON:\n" + draft
}

// Generate: draft, then a merge request when a lesson for the same kind already exists in dir.
// onStage fires per stage (name, elapsed seconds) so the caller can show progress; nil is fine.
// unchanged reports the merge added nothing: the caller skips the write and says so, instead of
// re-stamping the same file every run.
func Generate(ctx context.Context, cl *model.Client, dir string, r Record, onStage func(name string, secs float64)) (text string, unchanged bool, err error) {
	return generate(ctx, cl, dir, DraftPrompt(r, List(dir)), onStage)
}

func generate(ctx context.Context, cl *model.Client, dir, prompt string, onStage func(name string, secs float64)) (text string, unchanged bool, err error) {
	stage := func(name string) func() {
		t0 := time.Now()
		if onStage != nil {
			onStage(name, 0)
		}
		return func() {
			if onStage != nil {
				onStage(name+" done", time.Since(t0).Seconds())
			}
		}
	}
	doneDraft := stage("drafting the lesson")
	rep, err := ask(ctx, cl, prompt)
	doneDraft()
	if err != nil {
		return "", false, err
	}
	draft := strings.TrimSpace(rep)
	if path, ok := FindByKind(dir, NormalizeKind(KindOf(draft))); ok {
		if old, err := os.ReadFile(path); err == nil {
			done := stage("merging with " + NormalizeKind(KindOf(draft)))
			merged, err := ask(ctx, cl, MergePrompt(string(old), draft))
			done()
			if err == nil && strings.Contains(merged, "## Proof") {
				return strings.TrimSpace(merged), strings.TrimSpace(merged) == strings.TrimSpace(string(old)), nil
			}
		}
	}
	return draft, false, nil
}

func ask(ctx context.Context, cl *model.Client, prompt string) (string, error) {
	// medium effort, not high: a thinking budget clamped to the reply limit can eat the whole
	// reply and come back with empty content. Retry once thinking-off if that happens.
	for _, eff := range []string{"medium", "off"} {
		rep, err := cl.Chat(ctx, []model.Msg{{Role: "user", Content: prompt}}, nil,
			model.Params{Temperature: 0.2, TopP: 0.9, TopK: 20, MaxTokens: 8192, Effort: eff})
		if err != nil {
			return "", err
		}
		if strings.Contains(rep.Msg.Content, "## Proof") {
			return rep.Msg.Content, nil
		}
	}
	return "", fmt.Errorf("lesson: model returned no lesson (no ## Proof section)")
}

// frontmatter reads the leading --- block into a key -> value map.
func frontmatter(b []byte) map[string]string {
	lines := strings.Split(string(b), "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) != "---" {
		return nil
	}
	out := map[string]string{}
	for _, l := range lines[1:] {
		if strings.TrimSpace(l) == "---" {
			return out
		}
		if k, v, ok := strings.Cut(strings.TrimSpace(l), ":"); ok {
			out[k] = strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return out
}

var slugRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

// KindOf pulls the kind slug out of a lesson's frontmatter (or its first # heading).
func KindOf(text string) string {
	if fm := frontmatter([]byte(text)); fm != nil && slugRE.MatchString(fm["kind"]) {
		return fm["kind"]
	}
	for _, l := range strings.Split(text, "\n") {
		if h, ok := strings.CutPrefix(strings.TrimSpace(l), "# "); ok && slugRE.MatchString(h) {
			return h
		}
	}
	return ""
}

// NormalizeKind collapses the model's naming variants of the same bug into one slug, so the
// second run finds the first run's lesson and merges instead of duplicating: drop the noise
// words every model writes, stem trailing -ed/-s, sort. "robots-txt-disallowed-path-leak" and
// "robots-txt-disallow-leak" both become "disallow-robots".
var kindNoise = map[string]bool{"txt": true, "leak": true, "hidden": true, "unauth": true,
	"unauthenticated": true, "path": true, "endpoint": true, "file": true, "www": true, "in": true}

var kindAlias = map[string]string{"disallowed": "disallow"}

func NormalizeKind(slug string) string {
	var words []string
	seen := map[string]bool{}
	for _, w := range strings.FieldsFunc(slug, func(r rune) bool { return r == '-' || r == '_' }) {
		if kindNoise[w] {
			continue
		}
		if a, ok := kindAlias[w]; ok {
			w = a
		} else if len(w) > 2 && strings.HasSuffix(w, "s") && !strings.HasSuffix(w, "ss") {
			w = strings.TrimSuffix(w, "s")
		}
		if seen[w] {
			continue
		}
		seen[w] = true
		words = append(words, w)
	}
	sort.Strings(words)
	return strings.Join(words, "-")
}

// Meta is one saved lesson, for /skills and FindByKind.
type Meta struct {
	Name, Desc, Kind, Date, Source string
	Learned                        bool
	Dir                            string
}

// List reads every SKILL.md in dir, sorted by name. Learned lessons are the ones with
// learned: true in frontmatter; hand-written playbooks have none.
func List(dir string) []Meta {
	es, _ := os.ReadDir(dir)
	var out []Meta
	for _, e := range es {
		if !e.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name(), "SKILL.md"))
		if err != nil {
			continue
		}
		m := Meta{Name: e.Name(), Dir: filepath.Join(dir, e.Name())}
		if fm := frontmatter(b); fm != nil {
			m.Desc, m.Kind, m.Date, m.Source = fm["description"], fm["kind"], fm["date"], fm["source"]
			m.Learned = fm["learned"] == "true"
		}
		if m.Desc == "" || m.Kind == "" { // no frontmatter: first heading line is the desc
			for _, l := range strings.Split(string(b), "\n") {
				if l = strings.TrimSpace(l); l != "" && l != "---" {
					if m.Desc == "" {
						m.Desc = strings.TrimPrefix(l, "# ")
					}
					if m.Kind == "" && strings.HasPrefix(l, "# ") && slugRE.MatchString(strings.TrimPrefix(l, "# ")) {
						m.Kind = strings.TrimPrefix(l, "# ")
					}
				}
			}
		}
		if m.Kind == "" {
			m.Kind = e.Name()
		}
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// FindByKind: the saved lesson for a kind slug, if one exists. Kinds are compared normalized,
// so a new run's naming variant finds the lesson an earlier run saved under another slug.
func FindByKind(dir, kind string) (string, bool) {
	for _, m := range List(dir) {
		if m.Learned && NormalizeKind(m.Kind) == NormalizeKind(kind) {
			return filepath.Join(m.Dir, "SKILL.md"), true
		}
	}
	return "", false
}

// Write saves lesson text as ~/.osm/skills/<kind>/SKILL.md, stamping source and date into the
// frontmatter when the model left them out. Returns the file written.
func Write(dir, text, source string) (string, error) {
	if !strings.Contains(text, "## ") {
		return "", fmt.Errorf("lesson: no sections in the model output, refusing to save an empty lesson")
	}
	kind := NormalizeKind(KindOf(text))
	if kind == "" {
		kind = "learned-" + time.Now().Format("20060102-150405")
	}
	text = stamp(Redact(text), map[string]string{"learned": "true", "kind": kind, "date": time.Now().Format("2006-01-02"), "source": source})
	path := filepath.Join(dir, kind, "SKILL.md")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	if err := os.WriteFile(path, []byte(strings.TrimSpace(text)+"\n"), 0o644); err != nil {
		return "", err
	}
	return path, nil
}

// stamp sets frontmatter keys in place (appending them when the block or key is missing).
func stamp(text string, kv map[string]string) string {
	lines := strings.Split(text, "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) != "---" {
		var head []string
		for k, v := range kv {
			head = append(head, k+": "+v)
		}
		return "---\n" + strings.Join(head, "\n") + "\n---\n" + text
	}
	seen := map[string]bool{}
	for i := 1; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "---" {
			var add []string
			for k, v := range kv {
				if !seen[k] {
					add = append(add, k+": "+v)
				}
			}
			if len(add) > 0 {
				lines = append(lines[:i], append(add, lines[i:]...)...)
			}
			break
		}
		if k, _, ok := strings.Cut(strings.TrimSpace(lines[i]), ":"); ok && kv[k] != "" {
			lines[i] = k + ": " + kv[k] // rewrite, don't duplicate: first occurrence wins when reading
			seen[k] = true
		}
	}
	return strings.Join(lines, "\n")
}

// Forget deletes one lesson by name. The name must be a plain directory name, never a path.
func Forget(dir, name string) error {
	if !slugRE.MatchString(name) {
		return fmt.Errorf("lesson name %q is not a plain slug", name)
	}
	return os.RemoveAll(filepath.Join(dir, name))
}
