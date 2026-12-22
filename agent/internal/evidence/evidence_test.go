package evidence

import (
	"strings"
	"testing"
)

func verdict(t *testing.T, vs []Verdict, claim string) Verdict {
	t.Helper()
	for _, v := range vs {
		if v.Claim == claim || v.Given == claim {
			return v
		}
	}
	t.Fatalf("no verdict for %s in %+v", claim, vs)
	return Verdict{}
}

func TestKnownSolveIsAccepted(t *testing.T) {
	obs := []Obs{{ID: "e1", Input: "ls", Out: "note.txt"}, {ID: "e2", Input: "base32 -d note.txt", Out: "OSM{b4se32_d3c0ded}"}}
	vs := VerifyFlags("The flag is OSM{b4se32_d3c0ded}", "CTF challenge (crypto): ...", obs, true)
	v := verdict(t, vs, "OSM{b4se32_d3c0ded}")
	if !v.OK || v.ExecID != "e2" {
		t.Fatalf("want accepted with proof e2, got %+v", v)
	}
}

func TestFabricatedFlagIsRejected(t *testing.T) {
	obs := []Obs{{ID: "e1", Input: "cat cipher.txt", Out: "Uryyb"}}
	v := verdict(t, VerifyFlags("OSM{m4de_up_fl4g}", "", obs, true), "OSM{m4de_up_fl4g}")
	if v.OK || !strings.Contains(v.Reason, "does not appear") {
		t.Fatalf("want rejected (not in any output), got %+v", v)
	}
}

func TestFlagTheModelTypedIsRejected(t *testing.T) {
	// echo OSM{guess} "prints" the flag, but the model wrote it: not evidence
	obs := []Obs{{ID: "e1", Input: "echo OSM{gu3ssed_flag}", Out: "OSM{gu3ssed_flag}"}}
	v := verdict(t, VerifyFlags("OSM{gu3ssed_flag}", "", obs, true), "OSM{gu3ssed_flag}")
	if v.OK || !strings.Contains(v.Reason, "you typed") {
		t.Fatalf("want rejected (typed by the model), got %+v", v)
	}
}

func TestDecodedInsideCounts(t *testing.T) {
	// morse/t9 print the decoded text without the wrapper
	for _, out := range []string{"HIDDEN_SIGNAL_42", "HIDDEN SIGNAL 42"} {
		obs := []Obs{{ID: "e1", Input: "morse sig.txt", Out: out}}
		if v := verdict(t, VerifyFlags("OSM{HIDDEN_SIGNAL_42}", "", obs, true), "OSM{HIDDEN_SIGNAL_42}"); !v.OK {
			t.Errorf("out %q: want accepted, got %+v", out, v)
		}
	}
	obs := []Obs{{ID: "e1", Input: "cat x", Out: "abc"}} // inside shorter than 8 chars: too easy to hit by chance
	if v := verdict(t, VerifyFlags("OSM{abc}", "", obs, true), "OSM{abc}"); v.OK {
		t.Errorf("short inside accepted: %+v", v)
	}
}

func TestXorbruteGuesses(t *testing.T) {
	out := "key=17 len=20 -> OSM{x0r_f0und_it}\nkey=18 len=20 -> FLAG{n0t_a_r3al_one}"
	obs := []Obs{{ID: "e1", Input: "xorbrute P_E.exe", Out: out}}
	if v := verdict(t, VerifyFlags("OSM{x0r_f0und_it}", "", obs, false), "OSM{x0r_f0und_it}"); !v.OK {
		t.Errorf("exact flag in the format xorbrute found: want accepted, got %+v", v)
	}
	v := verdict(t, VerifyFlags("FLAG{n0t_a_r3al_one}", "", obs, false), "FLAG{n0t_a_r3al_one}")
	if v.OK || !strings.Contains(v.Reason, "xorbrute") {
		t.Errorf("FLAG{} placeholder guess: want rejected as a guess, got %+v", v)
	}
}

func TestFlagFromChallengeTextIsRejected(t *testing.T) {
	task := "CTF challenge (misc): ... flag format: EGCTF{OUTPUT}"
	obs := []Obs{{ID: "e1", Input: "cat challenge.txt", Out: "flag format: EGCTF{OUTPUT}"}}
	v := verdict(t, VerifyFlags("EGCTF{OUTPUT}", task, obs, true), "EGCTF{OUTPUT}")
	if v.OK || !strings.Contains(v.Reason, "challenge text") {
		t.Fatalf("want rejected (example format), got %+v", v)
	}
}

func TestAsPrintedUsesTheToolsWrapper(t *testing.T) {
	obs := []Obs{{ID: "e1", Input: "bf hint.txt", Out: "EGCTF{br41nf_ck_ok}"}}
	v := verdict(t, VerifyFlags("flag{br41nf_ck_ok}", "", obs, false), "EGCTF{br41nf_ck_ok}")
	if !v.OK || v.Given != "flag{br41nf_ck_ok}" {
		t.Fatalf("no format named: want the printed EGCTF{...}, got %+v", v)
	}
	v = verdict(t, VerifyFlags("flag{br41nf_ck_ok}", "", obs, true), "flag{br41nf_ck_ok}")
	if v.Claim != "flag{br41nf_ck_ok}" {
		t.Fatalf("format named: keep the model's wrapper, got %+v", v)
	}
}

func TestFlagsSkipPlaceholders(t *testing.T) {
	got := Flags("the format is FLAG{...} and EGCTF{...}, real one: EGCTF{97ea_mrlimbo_1c1975c86b}")
	if len(got) != 1 || got[0] != "EGCTF{97ea_mrlimbo_1c1975c86b}" {
		t.Fatalf("placeholders must not be claims: %v", got)
	}
	for _, f := range []string{"FLAG{...}", "flag{xxx}", "X{...}", "CTF{...}"} {
		if !Placeholder(f) {
			t.Errorf("%s is a placeholder", f)
		}
	}
	for _, f := range []string{"EGCTF{97ea_mrlimbo_1c1975c86b}", "OSM{in_the_box}", "FLAG{abc123def456}"} {
		if Placeholder(f) {
			t.Errorf("%s is a real claim", f)
		}
	}
}

func TestReasoningIsNotTheAnswer(t *testing.T) {
	if fs := Flags("<think>maybe OSM{s0me_guess}</think>I have not found it."); len(fs) != 0 {
		t.Fatalf("flags from the thinking part: %v", fs)
	}
}

func TestGenericClaimNeedsAnOutput(t *testing.T) {
	// not flag-shaped: the same gate for a Phase 2 finding
	obs := []Obs{{ID: "e7", Input: "curl -s '127.0.0.1:8000/item?id=1%27'", Out: "500 You have an error in your SQL syntax"}}
	if v := Check("error in your SQL syntax", obs, strings.Contains); !v.OK || v.ExecID != "e7" {
		t.Fatalf("want accepted with e7, got %+v", v)
	}
	if v := Check("admin panel exposed", obs, strings.Contains); v.OK {
		t.Fatalf("want rejected, got %+v", v)
	}
}

func TestTypedEarlierIsNotEvidence(t *testing.T) {
	planted := []Obs{{ID: "e1", Input: "write f.txt (1 lines)\nOSM{planted}"}, {ID: "e2", Input: "f.txt", Out: "OSM{planted}"}}
	if v := Check("OSM{planted}", planted, SeenIn); v.OK || !strings.Contains(v.Reason, "after you typed it") {
		t.Fatalf("a flag written by the model then read back passed the gate: %+v", v)
	}
	found := []Obs{{ID: "e1", Input: "cat c", Out: "OSM{real}"}, {ID: "e2", Input: "echo OSM{real}", Out: "OSM{real}"}}
	if v := Check("OSM{real}", found, SeenIn); !v.OK || v.ExecID != "e1" {
		t.Fatalf("a find typed later still counts: %+v", v)
	}
}

func TestWordInAPageIsNotAFlag(t *testing.T) {
	page := "<title>Administrator login</title> <a href=index.html>home</a>\nindex.html\nrobots.txt"
	for _, f := range []string{"flag{index.html}", "flag{Administrator}", "OSM{Administrator_login}", "flag{robots.txt}"} {
		for _, named := range []bool{true, false} {
			if v := VerifyFlags(f, "", []Obs{{ID: "e1", Input: "curl -s http://t/; ls", Out: page}}, named)[0]; v.OK {
				t.Errorf("%s accepted from a page: %+v", f, v)
			}
		}
	}
	for _, out := range []string{"decoded: in_the_box", "key=in the box", "  in_the_box\n", "x -> 'in_the_box'", "EGCTF{in_the_box}"} {
		if v := VerifyFlags("OSM{in_the_box}", "", []Obs{{ID: "e1", Input: "solve", Out: out}}, true)[0]; !v.OK {
			t.Errorf("a decoder's output %q refused: %+v", out, v)
		}
	}
}
