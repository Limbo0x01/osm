package tools

import (
	"os"
	"path/filepath"
	"strings"
)

// Agent is a kind of helper the user wrote: NAME.md in ~/.osm/agents, a leading --- block with description: (when
// the model should pick it) access: read (it only looks, as in plan mode)
// and model: provider/id (from config.json; default the main agent's), then its instructions. general.md is what a
// helper of no named kind gets.
type Agent struct {
	Name, Desc, Prompt, Model string
	ReadOnly                  bool
}

// explorer is always there; the user's explore.md replaces it.
var explorer = Agent{Name: "explore", ReadOnly: true, Desc: "only looks: maps code, files or endpoints and changes nothing",
	Prompt: "You only look. Read what the task needs and stop as soon as you can answer: don't look at the same thing twice. Report exact places (file:line, URL) and what is there."}

// Agents lists explore and the user's kinds in dir. The jail hides that folder: the model can't write itself one.
func Agents(dir string) []Agent {
	out := []Agent{explorer}
	files, _ := filepath.Glob(filepath.Join(dir, "*.md")) // sorted
	for _, f := range files {
		name := strings.TrimSuffix(filepath.Base(f), ".md")
		b, err := os.ReadFile(f)
		if err != nil || !skillName.MatchString(name) {
			continue
		}
		a := Agent{Name: name, Prompt: strings.TrimSpace(strings.ReplaceAll(string(b), "\r\n", "\n"))}
		if head, body, ok := strings.Cut(strings.TrimPrefix(a.Prompt, "---\n"), "\n---"); ok && strings.HasPrefix(a.Prompt, "---\n") {
			a.Prompt = strings.TrimSpace(body)
			for _, l := range strings.Split(head, "\n") {
				k, v, _ := strings.Cut(l, ":")
				v = strings.Trim(strings.TrimSpace(v), `"'`)
				switch strings.TrimSpace(k) {
				case "description":
					a.Desc = v
				case "model":
					a.Model = v
				case "access":
					a.ReadOnly = v != "full" // a misspelled limit still limits
				}
			}
		}
		if name == explorer.Name {
			out[0] = a
		} else {
			out = append(out, a)
		}
	}
	return out
}
