package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"osm/internal/term"
	"osm/internal/tools"
)

// Updates: osm runs from a git clone (setup.sh links the binary it builds there), and every release is a tag. A check
// asks the clone's origin for its tags; an update moves the clone to the newest one and runs setup.sh again.

var release = regexp.MustCompile(`^v(\d+)\.(\d+)\.(\d+)`)

// releaseOf: v0.2.41-2-g94efb93 -> 0 2 41; nil when it isn't a release (a "dev" build).
func releaseOf(v string) []int {
	m := release.FindStringSubmatch(v)
	if m == nil {
		return nil
	}
	var n []int
	for _, s := range m[1:] {
		i, _ := strconv.Atoi(s)
		n = append(n, i)
	}
	return n
}

// cloneDir is the clone this osm was built in, "" when it runs from somewhere else.
func cloneDir() string {
	exe, err := os.Executable()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	root := filepath.Dir(filepath.Dir(exe))
	if err != nil || filepath.Base(filepath.Dir(exe)) != "agent" {
		return ""
	}
	for _, f := range []string{".git", "agent/setup.sh"} {
		if _, err := os.Stat(filepath.Join(root, f)); err != nil {
			return ""
		}
	}
	return root
}

// quiet: a command that can't ask for anything: no terminal of its own, so git, ssh and sudo fail instead.
func quiet(cmd *exec.Cmd) *exec.Cmd {
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_SSH_COMMAND=ssh -oBatchMode=yes")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) } // its children too
	cmd.WaitDelay = time.Second
	return cmd
}

// newest is the newest release the clone's origin has, "" when have is that one, newer, or no release.
func newest(ctx context.Context, root, have string) (string, error) {
	mine := releaseOf(have)
	if root == "" || mine == nil {
		return "", errors.New("this osm wasn't built by setup.sh in a git clone: update it the way you installed it")
	}
	out, err := quiet(exec.CommandContext(ctx, "git", "-C", root, "ls-remote", "--tags", "--refs", "origin", "v*")).Output()
	if err != nil {
		return "", fmt.Errorf("can't ask for new versions: %w", err)
	}
	tag := ""
	for _, l := range strings.Fields(string(out)) {
		t, ok := strings.CutPrefix(l, "refs/tags/")
		if n := releaseOf(t); ok && n != nil && release.FindString(t) == t && slices.Compare(n, mine) > 0 {
			tag, mine = t, n
		}
	}
	return tag, nil
}

// update moves the clone to tag and builds it, writing progress to w, and reports whether changed files were kept.
// Your own commits stay: the tag is merged into the branch you are on. Uncommitted changes are stashed for the
// merge and put back after it; untracked files are never moved, git refuses a merge that would overwrite one.
// A conflict stops the update with your work intact: a merge conflict goes back to exactly where you were, and a
// stash that won't reapply stays in git stash. ask: a terminal is there, so sudo may ask for a password.
func update(ctx context.Context, root, tag string, w io.Writer, ask bool) (bool, error) {
	run := func(ctx context.Context, ask bool, dir, name string, args ...string) error {
		cmd := exec.CommandContext(ctx, name, args...)
		if cmd.Dir = dir; ask {
			cmd.Stdin = os.Stdin
		} else {
			quiet(cmd)
		}
		cmd.Stdout, cmd.Stderr = w, w
		return cmd.Run()
	}
	has := func(ref string) bool {
		return exec.CommandContext(ctx, "git", "-C", root, "rev-parse", "-q", "--verify", ref).Run() == nil
	}
	if has("MERGE_HEAD") || has("REBASE_HEAD") || has("CHERRY_PICK_HEAD") { // setting that aside would lose where it stood
		return false, fmt.Errorf("%s is in the middle of a merge, rebase or cherry-pick: finish that first", root)
	}
	out, err := exec.CommandContext(ctx, "git", "-C", root, "status", "--porcelain", "--untracked-files=no").Output()
	if err != nil {
		return false, fmt.Errorf("%s isn't a git clone osm can update", root)
	}
	dirty := strings.TrimSpace(string(out)) != ""
	if err := run(ctx, ask, root, "git", "fetch", "origin", "refs/tags/"+tag+":refs/tags/"+tag); err != nil {
		return false, fmt.Errorf("downloading %s: %w", tag, err)
	}
	// From here to the end of the merge nothing stops it, neither Esc nor Ctrl+C: halfway, your changes would be
	// in git stash alone. It is all local and takes a moment.
	git := func(args ...string) error { return run(context.WithoutCancel(ctx), false, root, "git", args...) }
	restore := func() error {
		err := git("stash", "pop")
		if err != nil { // a conflict: the stash is kept, and the clone isn't left half-merged
			git("checkout", "HEAD", "--", ".")
		}
		return err
	}
	if dirty {
		if err := git("stash", "push", "-m", "osm update: local changes"); err != nil {
			return false, fmt.Errorf("setting your changes aside: %w; nothing was changed", err)
		}
	}
	// A merge commit needs an identity; use yours when git has one. Unsigned: nobody is there for a passphrase.
	merge := []string{"merge", "--no-edit", "--no-gpg-sign", tag}
	if exec.Command("git", "-C", root, "config", "user.email").Run() != nil {
		merge = append([]string{"-c", "user.name=osm update", "-c", "user.email=osm@localhost"}, merge...)
	}
	if err := git(merge...); err != nil {
		git("merge", "--abort")
		if dirty && restore() != nil {
			return true, fmt.Errorf("your changes conflict with %s; the uncommitted ones are kept in git stash in %s (git stash pop)", tag, root)
		}
		return false, fmt.Errorf("your changes conflict with %s; nothing was changed. Merge %s by hand in %s, then run /update again", tag, tag, root)
	}
	if dirty {
		if err := restore(); err != nil {
			return true, fmt.Errorf("the code is %s now, but your changes conflict with it and are kept in git stash in %s: resolve them there (git stash pop), then run %s/agent/setup.sh", tag, root, root)
		}
	}
	if err := run(ctx, ask, filepath.Join(root, "agent"), "./setup.sh"); err != nil {
		return dirty, fmt.Errorf("the code is %s now but building it failed; run %s/agent/setup.sh in a terminal", tag, root)
	}
	return dirty, nil
}

// updateMain is osm -update.
func updateMain() int {
	// caught, so that a Ctrl+C can't end osm while your changes are set aside
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	root := cloneDir()
	tag, err := newest(ctx, root, version)
	if err == nil && tag == "" {
		fmt.Println("osm " + versionString() + " is the newest version")
		return 0
	}
	if err == nil {
		fmt.Println("updating osm " + versionString() + " to " + tag)
		var kept bool
		if kept, err = update(ctx, root, tag, os.Stdout, true); err == nil && kept {
			fmt.Println("your local changes were kept")
		}
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "osm: %v\n", err)
		return 2
	}
	return 0
}

// checkUpdate says so when a newer version is out; offline or not a clone: nothing.
func (c *chat) checkUpdate() {
	ctx, cancel := context.WithTimeout(c.life, 10*time.Second)
	defer cancel()
	if tag, err := newest(ctx, c.o.Clone, version); err == nil && tag != "" && c.life.Err() == nil {
		c.say(term.Cyan, "osm "+tag+" is out (you have "+versionString()+"): /update installs it")
	}
}

// update is /update.
func (c *chat) update() {
	ctx, cancel := context.WithCancel(c.life)
	defer cancel()
	c.mu.Lock()
	c.phase, c.step = "updating", 0
	c.mu.Unlock()
	out := &tools.Capped{}
	var tag string
	var kept bool
	var err error
	done := make(chan struct{})
	go func() {
		defer close(done)
		if tag, err = newest(ctx, c.o.Clone, version); err == nil && tag != "" {
			kept, err = update(ctx, c.o.Clone, tag, out, false)
		}
	}()
	c.wait(cancel, done)
	c.mu.Lock()
	c.phase = ""
	c.mu.Unlock()
	switch {
	case err != nil:
		ls := strings.Split(strings.TrimSpace(out.String()), "\n")
		for _, l := range ls[max(0, len(ls)-8):] {
			c.say(term.Dim, term.Cut(l, c.o.Width()))
		}
		c.say(term.Red, "update: "+err.Error())
	case tag == "":
		c.say(term.Dim, "osm "+versionString()+" is the newest version")
	default:
		keptNote := ""
		if kept {
			keptNote = ", your local changes kept"
		}
		c.say(term.Green, "updated to "+tag+keptNote+": /exit and start osm again to use it (/resume brings this conversation back)")
	}
}
