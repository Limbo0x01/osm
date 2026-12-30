package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"osm/internal/model"
	"osm/internal/term"
	"osm/internal/tools"
)

// The user is typing the next message when the question comes: its letters must not answer it, nor turn the questions off.
func TestTypedLettersDontAnswerAQuestion(t *testing.T) {
	if !tools.JailWorks() {
		t.Skip("bubblewrap not usable here")
	}
	r := newChat(t, "", reply("", "echo x > made.txt"), reply("declined-ok", ""))
	r.opts.Quiet = 400 * time.Millisecond
	r.start()
	r.typeKeys("/mode ask\r")
	r.waitFor(t, "mode: ask")
	r.typeKeys("write a file\r", "and ") // typing on, as the job starts
	r.waitFor(t, "[ run ]  [ skip ]  [ always ]")
	r.typeKeys("try a", "ny way") // y and a among them
	time.Sleep(200 * time.Millisecond)
	r.typeKeys("ya") // still typing
	time.Sleep(600 * time.Millisecond)
	if _, err := os.Stat(filepath.Join(r.opts.Cwd, "made.txt")); err == nil || strings.Contains(r.screen(), "✓ ran") {
		t.Fatal("a letter of the message answered the question")
	}
	r.typeKeys("n") // after a pause: an answer
	r.waitFor(t, "declined-ok")
	r.waitFor(t, "done in")
	r.typeKeys("\x7f\x7f\x7f\x7f") // the message begun
	r.exit(t)
	if out := r.transcript(); strings.Contains(out, "yolo") || strings.Count(out, "✗ skipped") != 1 {
		t.Fatalf("want the one question skipped, and the mode kept:\n%s", out)
	}
}

// Who wasn't typing answers at once, however fast.
func TestAKeyAnswersAtOnceWhenNothingWasTyped(t *testing.T) {
	c, _ := uiChat(t)
	c.o.Quiet = time.Hour
	c.typedAt = time.Now().Add(-4 * time.Hour)
	if c.question(); c.early() {
		t.Error("the first key was held back")
	}
	c.typedAt = time.Now()
	if c.question(); !c.early() || !c.early() {
		t.Error("a key of the message being typed would answer")
	}
}

// What a target sent can hold escapes: the screen shows them as ?, and so must a copy of it and /clip.
func TestCopiesHoldNoEscapes(t *testing.T) {
	c, buf := uiChat(t)
	const bad = "a\x1b[201~echo hi\rb\x1b]52;c;eA==\x07"
	c.msgs = []model.Msg{{Role: "assistant", Content: bad}}
	c.copyAnswer()
	if strings.ContainsAny(c.lastYank.Text, "\x1b\r\x07") || !strings.Contains(c.lastYank.Text, "echo hi") {
		t.Errorf("copied %q", c.lastYank.Text)
	}
	for _, from := range []string{"memory", "the file"} {
		c.lastYank = term.YankResult{Text: bad}
		if from == "the file" {
			c.lastYank = term.YankResult{}
			os.WriteFile(filepath.Join(c.o.Home, ".osm", "clipboard.txt"), []byte(bad), 0o600)
		}
		buf.Reset()
		c.clip()
		if out := buf.String(); strings.Contains(out, "\x1b[201~") || strings.Contains(out, "\x1b]52;c;eA") || !strings.Contains(out, "echo hi") {
			t.Errorf("/clip from %s printed %q", from, out)
		}
	}
}

// /export and /report write where the agent can write too.
func TestNewFileFollowsNoLinkOutOfTheFolder(t *testing.T) {
	c, _ := uiChat(t)
	c.o.Cwd = t.TempDir()
	out := t.TempDir()
	os.Symlink(out, filepath.Join(c.o.Cwd, "notes"))
	os.Symlink(filepath.Join(out, "b.md"), filepath.Join(c.o.Cwd, "b.md"))
	for _, p := range []string{"notes/a.md", "b.md", "../c.md"} {
		if err := c.newFile(p, "x"); err == nil {
			t.Errorf("%s was written", p)
		}
	}
	if es, _ := os.ReadDir(out); len(es) != 0 {
		t.Fatalf("written outside the folder: %v", es)
	}
	abs := filepath.Join(out, "asked.md") // a whole path is the user's own word
	if err := c.newFile("in.md", "x"); err != nil {
		t.Error(err)
	}
	if err := c.newFile(abs, "x"); err != nil {
		t.Error(err)
	}
	if err := c.newFile("in.md", "y"); err == nil || !strings.Contains(err.Error(), "exists") {
		t.Errorf("over another file: %v", err)
	}
	if st, err := os.Stat(filepath.Join(c.o.Cwd, "in.md")); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("in.md: %v", err)
	}
}
