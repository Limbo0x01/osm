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

// update moves the clone to tag and builds it, writing progress to w. It never touches local work: commits of your own
// or changed files in the way end it. ask: a terminal is there, so sudo may ask for a password.
func update(ctx context.Context, root, tag string, w io.Writer, ask bool) error {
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
	b, err := exec.CommandContext(ctx, "git", "-C", root, "symbolic-ref", "--short", "HEAD").Output()
	if branch := strings.TrimSpace(string(b)); err != nil || branch != "main" {
		return fmt.Errorf("%s isn't on its main branch (%q): run git switch main there first", root, branch)
	}
	if err := run(root, "git", "fetch", "origin", "refs/tags/"+tag+":refs/tags/"+tag); err != nil {
		return fmt.Errorf("downloading %s: %w", tag, err)
	}
	if err := run(root, "git", "merge", "--ff-only", tag); err != nil {
		return fmt.Errorf("%s has changes of its own that %s would overwrite; nothing was changed", root, tag)
	}
	if err := run(filepath.Join(root, "agent"), "./setup.sh"); err != nil {
		return fmt.Errorf("the code is %s now but building it failed; run %s/agent/setup.sh in a terminal", tag, root)
	}
	return nil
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
		err = update(ctx, root, tag, os.Stdout, true)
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
	var err error
	done := make(chan struct{})
	go func() {
		defer close(done)
		if tag, err = newest(ctx, c.o.Clone, version); err == nil && tag != "" {
			err = update(ctx, c.o.Clone, tag, out, false)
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
		c.say(term.Green, "updated to "+tag+": /exit and start osm again to use it (/resume brings this conversation back)")
	}
}
