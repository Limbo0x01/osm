package tools

import (
	"context"
	"slices"
	"strings"
	"testing"
)

// What a workspace isn't for is not offered, but loads by name, and comes up when a task names it.
func TestFocus(t *testing.T) {
	const dir = "../../../skills"
	all := Skills(dir)
	for _, b := range huntOnly {
		if !slices.ContainsFunc(all, func(s Skill) bool { return s.Name == b }) {
			t.Errorf("no playbook %s", b)
		}
	}
	names := func(focus string) string {
		var l []string
		for _, s := range (&Extra{Focus: focus, Skills: dir}).Offered() {
			l = append(l, s.Name)
		}
		return " " + strings.Join(l, " ") + " "
	}
	for _, m := range Missions {
		focus, c := m.ID, [2]string{"incident-response", "ctf-web"}
		switch focus {
		case Bounty:
			c[0] = "hunt-plan"
		case CTF:
			c = [2]string{"ctf-web", "hunt-plan"}
		}
		for _, b := range strings.Fields(m.Keep) {
			if !strings.Contains(names(focus), " "+b+" ") {
				t.Errorf("%s: keeps %s, which it doesn't offer", focus, b)
			}
		}
		l := names(focus)
		if !strings.Contains(l, " "+c[0]+" ") || strings.Contains(l, " "+c[1]+" ") || !strings.Contains(l, " sql-injection ") {
			t.Errorf("%s: %s", focus, l)
		}
		tl := newFiles(t)
		tl.Extra = &Extra{Focus: focus, Skills: dir}
		if r := tl.load(context.Background(), "playbooks"); strings.Contains(r.Out, c[1]+": ") {
			t.Errorf("%s lists %s", focus, c[1])
		}
		if r := tl.load(context.Background(), c[1]); strings.Contains(r.Out, "nothing called") {
			t.Errorf("%s: %s doesn't load by name", focus, c[1])
		}
		if fit, sure := tl.Extra.fitting("load " + c[1] + " and work by it"); !sure || fit[0].Name != c[1] {
			t.Errorf("%s: a task that names %s gets %v", focus, c[1], fit)
		}
		for _, w := range strings.FieldsFunc(tl.Extra.starters(), func(r rune) bool { return r == ',' }) {
			if n := strings.Fields(w)[0]; !strings.Contains(l, " "+n+" ") {
				t.Errorf("%s starts with %s, which it doesn't offer", focus, n)
			}
		}
		tl.PreloadFocus()
		for _, g := range groups {
			if want := slices.Contains(strings.Fields(m.Ready), g.name); tl.Loaded(g.tools[0]) != want {
				t.Errorf("%s has ready: %v", focus, tl.loaded)
			}
		}
		for _, g := range strings.Fields(m.Ready) {
			if !slices.ContainsFunc(groups, func(x group) bool { return x.name == g }) {
				t.Errorf("%s: no tools called %s", focus, g)
			}
		}
		if m.Name == "" || m.Short == "" || m.About == "" || m.Covers == "" || m.How == "" || MissionOf(focus) == nil {
			t.Errorf("%s lacks words", focus)
		}
	}
	if len(Missions) != 10 {
		t.Errorf("%d missions", len(Missions))
	}
	if n := strings.Count(names(""), " ") - 1; n != len(all) {
		t.Errorf("without a workspace %d of %d", n, len(all))
	}
}
