package tools

import (
	"context"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func addSkill(t *testing.T, dir, name, body string) {
	os.MkdirAll(filepath.Join(dir, name), 0o755)
	if err := os.WriteFile(filepath.Join(dir, name, "SKILL.md"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestSkillsListAndLoad(t *testing.T) {
	dir := t.TempDir()
	addSkill(t, dir, "idor", "\nIDOR: swap object ids\n\nsteps...\n")
	addSkill(t, dir, "jwt", "---\nname: jwt\ndescription: JWT attacks\n---\n# JWT\n")
	addSkill(t, dir, "bad name!", "x\n")
	sk := Skills(dir)
	if len(sk) != 2 || sk[0] != (Skill{"idor", "IDOR: swap object ids", filepath.Join(dir, "idor")}) || sk[1].Desc != "JWT attacks" {
		t.Fatalf("skills %+v", sk)
	}
	tl := newFiles(t)
	tl.Extra = &Extra{Skills: dir}
	if r := tl.Call(context.Background(), "load", `{"name":"idor"}`); !strings.HasPrefix(r.Out, "playbook idor (its folder, read-only in the box: "+filepath.Join(dir, "idor")+"):\n") || !strings.Contains(r.Out, "steps...") || r.Ran {
		t.Fatalf("load idor: %+v", r)
	}
	if r := tl.Call(context.Background(), "load", `{"name":"playbooks"}`); !strings.Contains(r.Out, "jwt: JWT attacks") {
		t.Fatalf("playbooks: %q", r.Out)
	}
	if s := string(tl.Schema()); !strings.Contains(s, "Playbooks: idor, jwt.") || !strings.Contains(s, "a playbook or a learned lesson") {
		t.Fatalf("description: %s", s)
	}
}

func TestLoadFindsLessonInLessonsDir(t *testing.T) {
	sk, ls := t.TempDir(), t.TempDir()
	addSkill(t, sk, "idor", "human playbook\n")
	addSkill(t, ls, "disallow-robot", "---\ndescription: robots.txt Disallow leak\nlearned: true\n---\n# disallow-robot\n## Proof\nx\n")
	tl := newFiles(t)
	tl.Extra = &Extra{Skills: sk, Lessons: ls}
	if r := tl.Call(context.Background(), "load", `{"name":"disallow-robot"}`); !strings.HasPrefix(r.Out, "playbook disallow-robot") || !strings.Contains(r.Out, "## Proof") {
		t.Fatalf("load lesson: %+v", r)
	}
	if r := tl.Call(context.Background(), "load", `{"name":"playbooks"}`); !strings.Contains(r.Out, "# learned lessons:") || !strings.Contains(r.Out, "* disallow-robot: robots.txt Disallow leak") {
		t.Fatalf("playbooks with lessons: %q", r.Out)
	}
	if s := string(tl.Schema()); !strings.Contains(s, "Lessons (learned): disallow-robot.") {
		t.Fatalf("description: %s", s)
	}
}

func TestManyPlaybooksAreCounted(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 31; i++ {
		addSkill(t, dir, fmt.Sprintf("s%02d", i), "a skill\n")
	}
	tl := newFiles(t)
	tl.Extra = &Extra{Skills: dir}
	if s := string(tl.Schema()); !strings.Contains(s, `Playbooks: 31, one for nearly every kind of bug`) {
		t.Fatalf("description: %s", s)
	}
}

// An agent picks a playbook by its description: two that say nearly the same can't be told apart.
func TestPlaybooksDiffer(t *testing.T) {
	sk := Skills("../../../skills")
	in, words := map[string]float64{}, make([]map[string]float64, len(sk))
	for i, s := range sk {
		words[i] = map[string]float64{}
		for _, w := range docWords(s.Desc + " " + strings.ReplaceAll(s.Name, "-", " ")) {
			if words[i][w] == 0 {
				in[w]++
			}
			words[i][w] = 1
		}
	}
	size := make([]float64, len(sk))
	for i := range sk {
		for w := range words[i] {
			words[i][w] = math.Log(float64(len(sk)) / in[w])
			size[i] += words[i][w] * words[i][w]
		}
	}
	for i := range sk {
		for j := range i {
			var both float64
			for w, v := range words[i] {
				both += v * words[j][w]
			}
			if c := both / math.Sqrt(size[i]*size[j]); c > 0.4 {
				t.Errorf("%s and %s are too alike (%.2f): say in their descriptions when to take which", sk[j].Name, sk[i].Name, c)
			}
		}
	}
}
