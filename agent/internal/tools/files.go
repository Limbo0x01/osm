package tools

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"unicode/utf8"
)

// The file tools run in Go, not in the jail, so they reach only the two folders the jail can write: the work
// folder and the jail's home (spilled outputs). Everything else stays hidden; run_shell still reads the rest.

const (
	outside  = "(outside the work folder: use run_shell)"
	maxLine  = 2000    // chars of one line shown by read
	maxGrep  = 2 << 20 // grep skips bigger files
	maxEdit  = 10 << 20
	grepHits = 100
)

var errOutside = errors.New(outside)

// resolve: p (relative to the work folder) with its symlinks resolved, if it lies in the work folder or the jail
// home: that folder, opened, and the path in it. A path's missing tail is kept as is (write creates it); a link that doesn't
// resolve is refused. The model's own jailed commands may put a link there afterwards, while the user is still asked:
// what goes through the os.Root can't leave the folder even then.
func (t *Tools) resolve(p string) (*os.Root, string, error) {
	if !filepath.IsAbs(p) {
		p = filepath.Join(t.Box.Dir, p)
	}
	q, rest := filepath.Clean(p), ""
	for {
		if r, err := filepath.EvalSymlinks(q); err == nil {
			q = filepath.Join(r, rest)
			break
		}
		if _, err := os.Lstat(q); err == nil { // exists but doesn't resolve: a dangling link could point anywhere
			return nil, "", errOutside
		}
		parent := filepath.Dir(q)
		if parent == q {
			return nil, "", errOutside
		}
		q, rest = parent, filepath.Join(filepath.Base(q), rest)
	}
	for _, root := range []string{t.Box.Dir, t.Box.Home} {
		if r, err := filepath.EvalSymlinks(root); err == nil && root != "" && (q == r || strings.HasPrefix(q, r+"/")) {
			in, _ := filepath.Rel(r, q)
			dir, err := os.OpenRoot(r)
			return dir, in, err
		}
	}
	return nil, "", errOutside
}

// rel names p for the model: relative to the work folder when inside it.
func (t *Tools) rel(p string) string {
	if d, err := filepath.EvalSymlinks(t.Box.Dir); err == nil {
		if r, err := filepath.Rel(d, p); err == nil && !strings.HasPrefix(r, "..") {
			return r
		}
	}
	return p
}

// readLine reads one line, keeping its first maxLine chars (the rest is read and dropped); false at the end.
func readLine(r *bufio.Reader) (string, bool) {
	var b []byte
	got, dropped := false, false
	for {
		frag, err := r.ReadSlice('\n')
		got = got || len(frag) > 0
		if room := maxLine*4 - len(b); len(frag) > room {
			frag, dropped = frag[:room], true
		}
		b = append(b, frag...)
		if err == bufio.ErrBufferFull {
			continue
		}
		if !got {
			return "", false
		}
		s := strings.TrimRight(strings.ToValidUTF8(string(b), "\uFFFD"), "\r\n")
		if rs := []rune(s); len(rs) > maxLine || dropped {
			s = string(rs[:min(len(rs), maxLine)]) + "…"
		}
		return s, true
	}
}

func (t *Tools) readFile(path string, offset, limit int) Result {
	dir, p, err := t.resolve(path)
	if err != nil {
		return Result{Out: outside, Input: path}
	}
	defer dir.Close()
	f, err := dir.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK, 0) // or a pipe makes it wait forever
	if err != nil {
		return Result{Out: fmt.Sprintf("(cannot read %s: %v)", path, cause(err)), Input: path}
	}
	defer f.Close()
	st, err := f.Stat()
	if err == nil && st.IsDir() {
		return Result{Out: "(a folder: use glob)", Input: path}
	}
	if err != nil || !st.Mode().IsRegular() {
		return Result{Out: "(not a plain file)", Input: path}
	}
	br := bufio.NewReaderSize(f, 64<<10)
	if head, _ := br.Peek(8192); bytes.IndexByte(head, 0) >= 0 {
		return Result{Out: fmt.Sprintf("(binary file, %d bytes: use run_shell, e.g. xxd or strings)", st.Size()), Input: path}
	}
	offset = max(offset, 1)
	if limit <= 0 {
		limit = 200
	}
	var out strings.Builder
	used, n := 0, 0
	for {
		s, ok := readLine(br)
		if !ok {
			break
		}
		if n++; n < offset {
			continue
		}
		l := fmt.Sprintf("%d\t%s\n", n, s)
		if n >= offset+limit || used+utf8.RuneCountInString(l) > t.Box.max() {
			out.WriteString(fmt.Sprintf("(more: offset=%d)", n))
			break
		}
		out.WriteString(l)
		used += utf8.RuneCountInString(l)
	}
	switch {
	case n == 0:
		return Result{Out: "(empty file)", Input: path, Ran: true}
	case out.Len() == 0:
		return Result{Out: fmt.Sprintf("(the file has %d lines)", n), Input: path, Ran: true}
	}
	return Result{Out: strings.TrimSuffix(out.String(), "\n"), Input: path, Ran: true}
}

// prefixed marks every line of s with p (an edit's - and + lines, for the user's approval).
func prefixed(s, p string) string { return p + strings.ReplaceAll(s, "\n", "\n"+p) }

const gitFixed = "(.git is read-only here)"

// inGit: p, as resolve gave it, lies in the folder's .git, which is read-only in the jail too (Box.command).
func inGit(p string) bool { return p == ".git" || strings.HasPrefix(p, ".git/") }

// put writes a file, but not in .git. resolve's path was checked before; this asks the opened file where it is: a
// link to there may have been put in the way a moment ago. What it made there itself, it takes away again.
// shortcut: empty folders that writeFile made through such a late link stay; git doesn't mind them
func (t *Tools) put(dir *os.Root, p, text string) error {
	f, err := dir.OpenFile(p, os.O_WRONLY|syscall.O_NONBLOCK, 0)
	made := errors.Is(err, fs.ErrNotExist)
	if made {
		f, err = dir.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	}
	if err != nil {
		return err
	}
	defer f.Close()
	at, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", f.Fd()))
	if err != nil {
		return err
	}
	if git := filepath.Join(dir.Name(), ".git"); at == git || strings.HasPrefix(at, git+"/") {
		if made {
			dir.Remove(p)
		}
		return errors.New(".git is read-only here")
	}
	if err := f.Truncate(0); err != nil {
		return err
	}
	if _, err = f.WriteString(text); err != nil {
		return err
	}
	return f.Close()
}

func (t *Tools) editFile(ctx context.Context, path, old, new string) Result {
	dir, p, err := t.resolve(path)
	if err != nil {
		return Result{Out: outside, Input: path}
	}
	defer dir.Close()
	if inGit(p) {
		return Result{Out: gitFixed, Input: path}
	}
	if old == "" {
		return Result{Out: "(old is empty: use write to create a file)", Input: path}
	}
	if st, err := dir.Stat(p); err == nil && !st.Mode().IsRegular() {
		return Result{Out: "(not a plain file)", Input: path}
	} else if err == nil && st.Size() > maxEdit {
		return Result{Out: fmt.Sprintf("(%s is over 10 MB: edit it with run_shell)", path), Input: path}
	}
	b, err := dir.ReadFile(p)
	if err != nil {
		return Result{Out: fmt.Sprintf("(cannot read %s: %v)", path, cause(err)), Input: path}
	}
	if n := strings.Count(string(b), old); n != 1 {
		return Result{Out: fmt.Sprintf("(old text found %d times: give more context)", n), Input: path}
	}
	in := "edit " + path + "\n" + prefixed(old, "- ") + "\n" + prefixed(new, "+ ")
	if r, ok := t.allowed(ctx, "edit", in); !ok {
		return r
	}
	if err := t.put(dir, p, strings.Replace(string(b), old, new, 1)); err != nil {
		return Result{Out: fmt.Sprintf("(cannot write %s: %v)", path, cause(err)), Input: in}
	}
	return Result{Out: "edited " + path, Input: in}
}

func (t *Tools) writeFile(ctx context.Context, path, content string) Result {
	dir, p, err := t.resolve(path)
	if err != nil {
		return Result{Out: outside, Input: path}
	}
	defer dir.Close()
	if inGit(p) {
		return Result{Out: gitFixed, Input: path}
	}
	in := fmt.Sprintf("write %s (%d lines)\n%s", path, len(strings.Split(strings.TrimSuffix(content, "\n"), "\n")), content)
	if r, ok := t.allowed(ctx, "write", in); !ok {
		return r
	}
	err = dir.MkdirAll(filepath.Dir(p), 0o755)
	if err == nil {
		err = t.put(dir, p, content)
	}
	if err != nil {
		return Result{Out: fmt.Sprintf("(cannot write %s: %v)", path, cause(err)), Input: in}
	}
	return Result{Out: fmt.Sprintf("wrote %s (%d bytes)", path, len(content)), Input: in}
}

func (t *Tools) grepFiles(pattern, path string) Result {
	in := pattern
	if path != "" {
		in += " in " + path
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return Result{Out: "(bad pattern: " + err.Error() + ")", Input: in}
	}
	dir, from, err := t.resolve(cmp.Or(path, "."))
	if err != nil {
		return Result{Out: outside, Input: in}
	}
	defer dir.Close()
	var hits []string
	filepath.WalkDir(filepath.Join(dir.Name(), from), func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() { // folders, links, devices
			return nil
		}
		if info, err := d.Info(); err != nil || info.Size() > maxGrep {
			return nil
		}
		in, _ := filepath.Rel(dir.Name(), p)
		b, err := dir.ReadFile(in)
		if err != nil || bytes.IndexByte(b[:min(len(b), 8192)], 0) >= 0 {
			return nil
		}
		for i, l := range strings.Split(string(b), "\n") {
			if re.MatchString(l) {
				l = strings.TrimRight(l, "\r")
				l = around(l, re)
				if hits = append(hits, fmt.Sprintf("%s:%d: %s", t.rel(p), i+1, l)); len(hits) == grepHits {
					hits = append(hits, "(stopped at 100 matches)")
					return filepath.SkipAll
				}
			}
		}
		return nil
	})
	if len(hits) == 0 {
		return Result{Out: "(no matches)", Input: in, Ran: true}
	}
	return Result{Out: t.Box.Limit(strings.Join(hits, "\n"), 0), Input: in, Ran: true}
}

// around: a long line cut to 300 chars around its first match (minified JS: the key sits 25 KB in).
func around(l string, re *regexp.Regexp) string {
	rs := []rune(l)
	if len(rs) <= 300 {
		return l
	}
	at := 0
	if loc := re.FindStringIndex(l); loc != nil { // nil when the match was the trailing \r grep trimmed
		at = utf8.RuneCountInString(l[:loc[0]])
	}
	from := max(0, min(at-100, len(rs)-300))
	out := string(rs[from : from+300])
	if from > 0 {
		out = "…" + out
	}
	if from+300 < len(rs) {
		out += "…"
	}
	return out
}

// globRE: a glob as an anchored regexp; ** spans folders ("**/*.go" matches a.go and x/y/b.go).
func globRE(p string) (*regexp.Regexp, error) {
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		switch {
		case strings.HasPrefix(p[i:], "**/"):
			b.WriteString("(.*/)?")
			i += 2
		case strings.HasPrefix(p[i:], "**"):
			b.WriteString(".*")
			i++
		case p[i] == '*':
			b.WriteString("[^/]*")
		case p[i] == '?':
			b.WriteString("[^/]")
		default:
			b.WriteString(regexp.QuoteMeta(p[i : i+1]))
		}
	}
	return regexp.Compile("^" + b.String() + "$")
}

func (t *Tools) globFiles(pattern string) Result {
	re, err := globRE(pattern)
	if err != nil {
		return Result{Out: "(bad pattern: " + err.Error() + ")", Input: pattern}
	}
	root, err := filepath.EvalSymlinks(t.Box.Dir)
	if err != nil {
		return Result{Out: "(no work folder: " + err.Error() + ")", Input: pattern}
	}
	var names []string
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if r := t.rel(p); re.MatchString(r) {
				names = append(names, r)
			}
		}
		return nil
	})
	if len(names) == 0 {
		return Result{Out: "(no matches)", Input: pattern, Ran: true}
	}
	sort.Strings(names)
	return Result{Out: t.Box.Limit(strings.Join(names, "\n"), 0), Input: pattern, Ran: true}
}

// cause drops the path from a file error: the model sees the path it gave, not the resolved one.
func cause(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}
