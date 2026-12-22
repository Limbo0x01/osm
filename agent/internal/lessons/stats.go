package lessons

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"osm/internal/blackboard"
)

// Stat is one lesson's track record, keyed by normalized kind.
type Stat struct {
	Loaded int    `json:"loaded"` // runs that loaded this lesson
	Solved int    `json:"solved"` // of those, runs that solved
	Last   string `json:"last"`   // last load, YYYY-MM-DD
}

// stats live in .stats.json next to the lesson dirs (List only reads directories, so it
// never sees it). Recording is one write per run; the file is the source of truth.
func statsPath(dir string) string { return filepath.Join(dir, ".stats.json") }

func LoadStats(dir string) map[string]*Stat {
	b, err := os.ReadFile(statsPath(dir))
	if err != nil {
		return map[string]*Stat{}
	}
	m := map[string]*Stat{}
	_ = json.Unmarshal(b, &m)
	if m == nil {
		m = map[string]*Stat{}
	}
	return m
}

func saveStats(dir string, m map[string]*Stat) {
	b, _ := json.MarshalIndent(m, "", "  ")
	tmp := statsPath(dir) + ".tmp"
	if os.WriteFile(tmp, append(b, '\n'), 0o600) == nil {
		os.Rename(tmp, statsPath(dir))
	}
}

// RecordUse counts every distinct lesson a run loaded, once per kind. solved is the run's
// verdict: the evidence gate accepted a flag. Called from the chat after Gate and from the
// one-shot after Run, so the stats follow the same path as the lessons themselves. execs: this job's calls only
// (a conversation's earlier jobs were counted when they ended).
func RecordUse(dir string, execs []blackboard.Exec, solved bool) {
	names := map[string]bool{} // load also takes tool groups and playbooks: those aren't lessons
	for _, l := range List(dir) {
		names[l.Name] = true
	}
	seen := map[string]bool{}
	m := LoadStats(dir)
	for _, e := range execs {
		if e.Tool != "load" || !names[e.Input] { // Input is the name as load took it
			continue
		}
		if k := NormalizeKind(e.Input); k != "" && !seen[k] {
			seen[k] = true
			s := m[k]
			if s == nil {
				s = &Stat{}
				m[k] = s
			}
			s.Loaded++
			s.Last = time.Now().Format("2006-01-02")
			if solved {
				s.Solved++
			}
		}
	}
	if len(seen) > 0 {
		saveStats(dir, m)
	}
}

// Stale: loaded at least 3 times, solved zero. The lesson is probably out of date for the
// current targets; /lessons flags it, the human decides (forget, fix, or leave it).
func Stale(m map[string]*Stat) []string {
	var out []string
	for k, s := range m {
		if s.Loaded >= 3 && s.Solved == 0 {
			out = append(out, k)
		}
	}
	return out
}
