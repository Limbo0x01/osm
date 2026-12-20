package tools

import (
	"context"
	"fmt"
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
	if s := string(tl.Schema()); !strings.Contains(s, "Playbooks: idor, jwt.") || !strings.Contains(s, "or a playbook") {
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
	if s := string(tl.Schema()); !strings.Contains(s, `Playbooks: 31 (load \"playbooks\" lists them).`) {
		t.Fatalf("description: %s", s)
	}
}
