package tools

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Skill is a playbook: ~/.osm/skills/<Name>/SKILL.md, the user's own (never the work folder's: that may be the
// target's text). Desc is its first line, or the description: field of a front matter block.
type Skill struct{ Name, Desc, Dir string }

// installRE: a playbook's section on installing programs, up to the next one.
var installRE = regexp.MustCompile(`(?s)## Prerequisites\n.*?(\n## )`)

var skillName = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// Skills lists the playbooks in dir, sorted by name.
func Skills(dir string) []Skill {
	es, _ := os.ReadDir(dir) // sorted by name
	var out []Skill
	for _, e := range es {
		d := filepath.Join(dir, e.Name())
		if f, err := os.Open(filepath.Join(d, "SKILL.md")); err == nil && skillName.MatchString(e.Name()) {
			out = append(out, Skill{e.Name(), describe(f), d})
			f.Close()
		}
	}
	return out
}

// describe: the description: field of a leading --- block, else the first non-empty line after it.
func describe(f *os.File) string {
	sc := bufio.NewScanner(f)
	front, first := false, ""
	for n := 0; sc.Scan() && n < 50; n++ {
		l := strings.TrimSpace(sc.Text())
		switch {
		case n == 0 && l == "---":
			front = true
		case front && l == "---":
			front = false
		case front:
			if v, ok := strings.CutPrefix(l, "description:"); ok {
				return strings.Trim(strings.TrimSpace(v), `"'`)
			}
		case l != "":
			if first == "" {
				first = l
			}
			return first
		}
	}
	return first
}

// playbookList: the playbooks for load's description: their names, or past 30 only how many.
func playbookList(sk []Skill) string {
	if len(sk) > 30 {
		return fmt.Sprintf(" Playbooks: %d, one for nearly every kind of bug and CTF category (load \"playbooks\" lists them). Before you test for a kind of bug, load its playbook by name: idor, sql-injection, xss, ssrf, jwt, ctf-web...", len(sk))
	}
	var n []string
	for _, s := range sk {
		n = append(n, s.Name)
	}
	if len(n) == 0 {
		return ""
	}
	return " Playbooks: " + strings.Join(n, ", ") + "."
}

// playbook: load's answer for a playbook name or "playbooks"; ok=false when name is neither.
// Human playbooks live in Skills, learned lessons in Lessons (the agent's own writes); the
// agent loads either the same way, but they never mix in storage.
func (t *Tools) playbook(name string) (string, bool) {
	sk, ls := Skills(t.Extra.Skills), Skills(t.Extra.Lessons)
	if name == "playbooks" {
		var l []string
		for _, s := range sk {
			l = append(l, s.Name+": "+short(s.Desc))
		}
		if len(ls) > 0 {
			l = append(l, "# learned lessons:")
			for _, s := range ls {
				l = append(l, "* "+s.Name+": "+short(s.Desc))
			}
		}
		if len(l) == 0 {
			return "no playbooks, no lessons yet", true
		}
		return strings.Join(l, "\n"), true
	}
	for _, s := range append(append([]Skill{}, sk...), ls...) {
		if s.Name == name {
			b, err := os.ReadFile(filepath.Join(s.Dir, "SKILL.md"))
			if err != nil {
				return "(cannot read playbook " + name + ": " + cause(err).Error() + ")", true
			}
			t.have(name)
			whole := strings.ToValidUTF8(string(b), "\uFFFD")
			if i := strings.Index(whole, "\n---"); strings.HasPrefix(whole, "---\n") && i > 0 { // the front matter is for the list
				whole = strings.TrimLeft(whole[i+4:], "-\n")
			}
			kit := ""
			if t.Extra.Kit != nil {
				if kit = t.Extra.Kit(name); kit != "" { // its own list says how to install programs, which can't be done from here
					whole, kit = installRE.ReplaceAllString(whole, "$1"), kit+"\n\n"
				}
			}
			text := []rune(mermaid.ReplaceAllString(whole, ""))
			out := fmt.Sprintf("playbook %s (its folder, read-only in the box: %s):\n%s%s", name, s.Dir, kit, string(text[:min(len(text), 4000)]))
			if len(text) > 4000 { // long playbooks: the start here, the rest on request
				out += fmt.Sprintf("\n… (the first 4000 of %d chars; read %s for the rest)", len(text), filepath.Join(s.Dir, "SKILL.md"))
				var more []string
				for _, l := range strings.Split(string(text[4000:]), "\n") {
					if h, ok := strings.CutPrefix(l, "## "); ok {
						more = append(more, strings.TrimSpace(h))
					}
				}
				if len(more) > 0 {
					out += "\nThe rest: " + cut(strings.Join(more, " · "), 500) + `. knowledge "` + strings.ReplaceAll(name, "-", " ") + ` WORDS" finds the part you need.`
				}
			}
			return out, true
		}
	}
	return "", false
}

// short: a description cut for the playbook list (90 of them are sent at once): 120 chars keep the topic and
// the start of its "use when".
func short(d string) string {
	if r := []rune(d); len(r) > 120 {
		return string(r[:119]) + "…"
	}
	return d
}

// lessonList: the learned lessons for load's description, or "" when there are none.
func lessonList(ls []Skill) string {
	if len(ls) == 0 {
		return ""
	}
	var n []string
	for _, s := range ls {
		n = append(n, s.Name)
	}
	return " Lessons (learned): " + strings.Join(n, ", ") + "."
}
