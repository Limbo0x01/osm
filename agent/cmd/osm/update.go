package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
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

// update moves the clone to tag and builds it, writing progress to w, and reports whether local work was kept.
// Your own commits stay: the tag is merged into the branch you are on. Uncommitted changes are stashed for the
// merge and put back after it. A conflict either way stops the update with your work intact: a merge conflict
// aborts back to exactly where you were, and a stash that won't reapply stays in git stash for you to resolve.
// ask: a terminal is there, so sudo may ask for a password.
func update(ctx context.Context, root, tag string, w io.Writer, ask bool) (bool, error) {
	run := func(dir, name string, args ...string) error {
		cmd := exec.CommandContext(ctx, name, args...)
		if cmd.Dir = dir; ask {
			cmd.Stdin = os.Stdin
		} else {
			quiet(cmd)
		}
		cmd.Stdout, cmd.Stderr = w, w
		return cmd.Run()
	}
	git := func(args ...string) error { return run(root, "git", args...) }
	// restore puts the stashed changes back; on a conflict it leaves the tree clean and the stash kept,
	// so the clone is never left half-merged.
	restore := func() error {
		if err := git("stash", "pop"); err != nil {
			git("checkout", "HEAD", "--", ".")
			return err
		}
		return nil
	}
	out, err := exec.CommandContext(ctx, "git", "-C", root, "status", "--porcelain").Output()
	if err != nil {
		return false, fmt.Errorf("%s isn't a git clone osm can update", root)
	}
	dirty := strings.TrimSpace(string(out)) != ""
	if err := git("fetch", "origin", "refs/tags/"+tag+":refs/tags/"+tag); err != nil {
		return false, fmt.Errorf("downloading %s: %w", tag, err)
	}
	if dirty {
		if err := git("stash", "push", "--include-untracked", "-m", "osm update: local changes"); err != nil {
			return false, fmt.Errorf("setting your changes aside: %w; nothing was changed", err)
		}
	}
	// A merge commit needs an identity; use yours when git has one.
	ident := []string{"-c", "user.name=osm update", "-c", "user.email=osm@localhost"}
	if exec.CommandContext(ctx, "git", "-C", root, "config", "user.email").Run() == nil {
		ident = nil
	}
	if err := git(append(ident, "merge", "--no-edit", tag)...); err != nil {
		git("merge", "--abort")
		if dirty {
			restore()
		}
		return false, fmt.Errorf("your changes conflict with %s; nothing was changed. Merge %s by hand in %s, then run /update again", tag, tag, root)
	}
	if dirty {
		if err := restore(); err != nil {
			return true, fmt.Errorf("the code is %s now, but your changes conflict with it and are kept in git stash in %s: resolve them there (git stash pop), then run %s/agent/setup.sh", tag, root, root)
		}
	}
	if err := run(filepath.Join(root, "agent"), "./setup.sh"); err != nil {
		return dirty, fmt.Errorf("the code is %s now but building it failed; run %s/agent/setup.sh in a terminal", tag, root)
	}
	return dirty, nil
}

// updateMain is osm -update.
func updateMain() int {
	ctx := context.Background()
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
