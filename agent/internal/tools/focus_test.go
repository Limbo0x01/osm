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
	for focus, c := range map[string][2]string{Bounty: {"hunt-plan", "ctf-web"}, CTF: {"ctf-web", "hunt-plan"}} {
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
		if tl.Loaded("prove_xss") != (focus == Bounty) || tl.Loaded("job_start") != (focus == CTF) {
			t.Errorf("%s has ready: %v", focus, tl.loaded)
		}
	}
	if n := strings.Count(names(""), " ") - 1; n != len(all) {
		t.Errorf("without a workspace %d of %d", n, len(all))
	}
}
