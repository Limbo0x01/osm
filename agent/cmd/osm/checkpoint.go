package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"

	"osm/internal/term"
)

// Checkpoints are plain copies of the work folder in RUN/checkpoints/N (the run folder is never inside the work
// folder: workDir sees to that). A copy, not git: the folder may be any tree, and nothing must touch its .git.

var maxCheckpointBytes, maxCheckpointFiles int64 = 1 << 30, 20000

// snapshot copies dir to dest: regular files (with their modes), folders and symlinks (as links). It refuses a
// folder over the caps before copying anything.
func snapshot(dir, dest string) error {
	var files, size int64
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type().IsRegular() {
			info, err := d.Info()
			if err != nil {
				return err
			}
			size += info.Size()
		}
		if files++; files > maxCheckpointFiles {
			return fmt.Errorf("the folder has more than %d files", maxCheckpointFiles)
		}
		if size > maxCheckpointBytes {
			return fmt.Errorf("the folder is over %d GB", maxCheckpointBytes>>30)
		}
		return nil
	})
	if err != nil {
		return err
	}
	return copyTree(dir, dest)
}

// copyTree copies src over dst. What it writes is never followed: anything but a folder already at a path is
// removed first, so a link the agent planted cannot send a write out of the folder, and a read-only file is
// replaced, not opened. A job may still run and swap in a link meanwhile: the os.Roots keep it all in the two folders.
// Folders get their owner's rwx so their files can be written (challenge folders are often read-only).
func copyTree(src, dst string) error {
	if err := os.MkdirAll(dst, 0o700); err != nil {
		return err
	}
	from, err := os.OpenRoot(src)
	if err != nil {
		return err
	}
	defer from.Close()
	to, err := os.OpenRoot(dst)
	if err != nil {
		return err
	}
	defer to.Close()
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error { // not from.FS(): it refuses names that aren't UTF-8
		if err != nil {
			return err
		}
		p, _ = filepath.Rel(src, p)
		info, err := d.Info()
		if err != nil {
			return err
		}
		if old, err := to.Lstat(p); err == nil && (!old.IsDir() || !d.IsDir()) {
			if err := to.RemoveAll(p); err != nil {
				return err
			}
		}
		switch {
		case d.IsDir():
			if err := to.MkdirAll(p, 0o700); err != nil {
				return err
			}
			return to.Chmod(p, info.Mode().Perm()|0o700)
		case d.Type()&fs.ModeSymlink != 0:
			l, err := from.Readlink(p)
			if err != nil {
				return err
			}
			return to.Symlink(l, p)
		case d.Type().IsRegular():
			return copyFile(from, to, p, info.Mode().Perm())
		}
		return nil // fifos, sockets, devices: not copied
	})
}

func copyFile(from, to *os.Root, p string, mode fs.FileMode) error {
	in, err := from.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK, 0) // it may have become a pipe
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := to.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	return errors.Join(err, out.Chmod(mode), out.Close())
}

// restore puts dir back as src holds it, then removes what src lacks; removed counts the topmost entries removed.
func restore(src, dir string) (removed int, err error) {
	if err := copyTree(src, dir); err != nil {
		return 0, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return 0, err
	}
	defer root.Close()
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == dir {
			return err
		}
		p, _ = filepath.Rel(dir, p)
		if _, err := os.Lstat(filepath.Join(src, p)); errors.Is(err, fs.ErrNotExist) {
			removed++
			if err := root.RemoveAll(p); err != nil {
				return err
			}
			if d.IsDir() {
				return filepath.SkipDir
			}
		} else if err != nil {
			return err
		}
		return nil
	})
	return removed, err
}

// checkpoints: the run's checkpoint numbers, oldest first.
func (c *chat) checkpoints() []int {
	es, _ := os.ReadDir(filepath.Join(c.run, "checkpoints"))
	var n []int
	for _, e := range es {
		if i, err := strconv.Atoi(e.Name()); err == nil {
			n = append(n, i)
		}
	}
	slices.Sort(n)
	return n
}

func (c *chat) checkpointDir(n int) string {
	return filepath.Join(c.run, "checkpoints", strconv.Itoa(n))
}

// checkpoint copies the work folder into the next checkpoint and returns its number.
func (c *chat) checkpoint() (int, error) {
	n := 1
	if cp := c.checkpoints(); len(cp) > 0 {
		n = cp[len(cp)-1] + 1
	}
	dest := c.checkpointDir(n)
	if err := snapshot(c.eng.Tools.Box.Dir, dest); err != nil {
		os.RemoveAll(dest)
		return 0, err
	}
	return n, nil
}

func (c *chat) stamp(n int) string {
	if st, err := os.Stat(c.checkpointDir(n)); err == nil {
		return st.ModTime().Format("15:04")
	}
	return "?"
}

// undo lists the checkpoints, or puts the work folder back as at one (the last by default), after asking.
func (c *chat) undo(arg string) {
	if c.eng == nil {
		c.say(term.Dim, "no work folder yet: run a job first")
		return
	}
	cp := c.checkpoints()
	if len(cp) == 0 {
		c.say(term.Dim, "no checkpoints: /checkpoint saves one")
		return
	}
	if arg == "list" {
		for _, n := range cp {
			c.say(term.Plain, fmt.Sprintf("  %d  %s", n, c.stamp(n)))
		}
		return
	}
	n := cp[len(cp)-1]
	if arg != "" {
		i, err := strconv.Atoi(arg)
		if err != nil || !slices.Contains(cp, i) {
			c.say(term.Red, "no checkpoint "+arg+"; /undo list shows them")
			return
		}
		n = i
	}
	dir := c.eng.Tools.Box.Dir
	if !c.yesNo(fmt.Sprintf("put %s back as at checkpoint %d (%s)? files added since are deleted. y: yes · n: no", tilde(dir, c.o.Home), n, c.stamp(n))) {
		return
	}
	removed, err := restore(c.checkpointDir(n), dir)
	if err != nil {
		c.say(term.Red, "restore stopped part way: "+err.Error())
		return
	}
	c.say(term.Green, fmt.Sprintf("restored checkpoint %d: %d files added since removed", n, removed))
}
