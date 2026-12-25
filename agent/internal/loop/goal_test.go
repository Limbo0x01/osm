package loop

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"osm/internal/model"
)

func pursue(t *testing.T, r *rig, g *Goal) []model.Msg {
	t.Helper()
	out, _, err := r.eng.Pursue(context.Background(), []model.Msg{{Role: "user", Content: r.state.Task}}, g)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func sentText(r *rig, i int) string {
	b, _ := json.Marshal(r.fake.reqs[i]["messages"])
	return string(b)
}

func TestGoalGoesOnUntilTheCheckAgrees(t *testing.T) {
	r := newRig(t, shellCall("echo one > a.txt; cat a.txt"), answer("a.txt is written"),
		answer("GOAL: NOT MET. b.txt is missing"),
		shellCall("echo two > b.txt; cat b.txt"), answer("both are written"), answer("I looked.\n**GOAL: MET**"))
	r.state.Task = "write a.txt and b.txt"
	r.eng.Cfg.NoFlagCheck = true
	g := &Goal{Rounds: 5}
	out := pursue(t, r, g)
	if g.Status != "met" || g.Round != 2 || g.Report != "both are written" || g.Missing != "b.txt is missing" {
		t.Fatalf("%+v\n%s", g, r.log.String())
	}
	if len(out) != 2 || !strings.Contains(out[1].Content, "both are written") {
		t.Fatalf("conversation: %+v", out)
	}
	if s := sentText(r, 3); !strings.Contains(s, "b.txt is missing") || !strings.Contains(s, "a.txt is written") || !strings.Contains(s, "write a.txt and b.txt") {
		t.Fatalf("round 2 started without the summary: %s", s)
	}
	if s := sentText(r, 2); !strings.Contains(s, "a.txt is written") || strings.Contains(s, "keep working until") {
		t.Fatalf("the check isn't a conversation of its own: %s", s)
	}
	b, _ := os.ReadFile(filepath.Join(r.run, "goal.json"))
	var saved Goal
	if json.Unmarshal(b, &saved); saved.Status != "met" || saved.Round != 2 {
		t.Fatalf("goal.json: %s", b)
	}
	if r.eng.Tools.Plan || r.eng.Cfg.MaxSteps != 10 {
		t.Fatal("the check or a round changed the engine's settings")
	}
}

func TestGoalCheckCannotChangeAnything(t *testing.T) {
	r := newRig(t, answer("done"), shellCall("touch planted"), answer("GOAL: MET"))
	r.eng.Cfg.NoFlagCheck = true
	pursue(t, r, &Goal{Rounds: 1})
	if _, err := os.Stat(filepath.Join(r.dir, "planted")); err == nil {
		t.Fatal("the check wrote a file")
	}
}

func TestGoalEndings(t *testing.T) {
	flag := shellCall("base64 -d cipher.txt")
	for _, c := range []struct {
		name, status string
		round        int
		prove, plain bool
		replies      []string
	}{
		{"a flag through the gate needs no check", "met", 1, true, false, []string{flag, answer("OSM{in_the_box}")}},
		{"a claimed bug without proof", "unproven", 1, true, true, []string{answer("found an XSS"), answer("GOAL: MET")}},
		{"nothing new twice", "stuck", 2, false, true, []string{answer("hm"), answer("GOAL: NOT MET, all of it"), answer("hm"), answer("GOAL: NOT MET, all of it")}},
		{"out of rounds", "limit", 1, false, true, []string{flag, answer("hm"), answer("GOAL: NOT MET, all of it")}},
		{"no verdict is no yes", "limit", 1, false, true, []string{flag, answer("hm"), answer("looks great")}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, c.replies...)
			r.eng.Cfg.NoFlagCheck = c.plain
			g := &Goal{Rounds: 2, Prove: c.prove}
			if c.status == "limit" {
				g.Rounds = 1
			}
			pursue(t, r, g)
			if g.Status != c.status || g.Round != c.round {
				t.Fatalf("%+v\n%s", g, r.log.String())
			}
		})
	}
}

// Guidance that arrives with a round's last reply opens another round, and stays known in the later ones.
func TestLateGuidanceIsNotLost(t *testing.T) {
	r := newRig(t, answer("done"), answer("done, in blue"), answer("GOAL: MET"))
	r.eng.Cfg.NoFlagCheck = true
	texts := []string{"make it blue"}
	r.eng.Cfg.Inbox = func() []string { x := texts; texts = nil; return x }
	g := &Goal{Rounds: 3}
	pursue(t, r, g)
	if g.Status != "met" || g.Round != 2 || !strings.Contains(sentText(r, 1), "make it blue") || !strings.Contains(sentText(r, 2), "make it blue") {
		t.Fatalf("%+v\n%s", g, sentText(r, 1))
	}
}

func TestGoalGoesOnWhereItStopped(t *testing.T) {
	r := newRig(t, shellCall("echo one > a.txt; cat a.txt"), answer("a.txt is written"), answer("GOAL: NOT MET. b.txt is missing"),
		answer("both are written"), answer("GOAL: MET"))
	r.state.Task = "write a.txt and b.txt"
	r.eng.Cfg.NoFlagCheck = true
	pursue(t, r, &Goal{Rounds: 1})
	g := LoadGoal(r.run)
	if g == nil || g.Status != "limit" {
		t.Fatalf("%+v", g)
	}
	g.Rounds, g.Proven, g.Added = 3, []string{"an earlier proof"}, "\n\nThe user added: hurry"
	r.state.Task = g.Goal + g.Added
	pursue(t, r, g)
	if g.Status != "met" || g.Round != 2 || g.Rounds != 4 || len(g.Proven) != 1 || g.Goal != "write a.txt and b.txt" {
		t.Fatalf("%+v", g)
	}
	if s := sentText(r, 3); !strings.Contains(s, "Round 2") || !strings.Contains(s, "b.txt is missing") || !strings.Contains(s, "hurry") || !strings.Contains(s, "a.txt is written") {
		t.Fatalf("it began anew: %s", s)
	}
	if LoadGoal(t.TempDir()) != nil {
		t.Fatal("a goal from nowhere")
	}
}
