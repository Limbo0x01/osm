package tools

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"unicode/utf8"
)

func newFiles(t *testing.T) *Tools {
	return &Tools{Box: Box{Dir: t.TempDir(), Home: t.TempDir(), Spill: t.TempDir()}}
}

func TestPathsStayInTheWorkFolder(t *testing.T) {
	tl, outside := newFiles(t), t.TempDir()
	os.WriteFile(filepath.Join(outside, "secret"), []byte("k\n"), 0o600)
	os.Symlink(filepath.Join(outside, "secret"), filepath.Join(tl.Box.Dir, "link"))
	os.Symlink(outside, filepath.Join(tl.Box.Dir, "linkdir"))
	for _, p := range []string{"../x", filepath.Join(outside, "secret"), "link", "/etc/passwd"} {
		if r := tl.readFile(p, 0, 0); r.Out != "(outside the work folder: use run_shell)" {
			t.Errorf("read %s: %q", p, r.Out)
		}
	}
	if r := tl.writeFile(context.Background(), "linkdir/new", "x"); !strings.Contains(r.Out, "outside the work folder") {
		t.Errorf("write through a symlinked folder: %q", r.Out)
	}
	if _, err := os.Stat(filepath.Join(outside, "new")); err == nil {
		t.Fatal("wrote outside the work folder")
	}
	os.WriteFile(filepath.Join(tl.Box.Home, "out.txt"), []byte("spilled\n"), 0o600)
	if r := tl.readFile(filepath.Join(tl.Box.Home, "out.txt"), 0, 0); !strings.Contains(r.Out, "1\tspilled") || !r.Ran {
		t.Errorf("jail home read: %+v", r)
	}
}

// A job of the model's own can put a link in a file's place while the user is asked about the call.
func TestFileToolsDontFollowALinkPutThereLate(t *testing.T) {
	tl, host, ctx := newFiles(t), filepath.Join(t.TempDir(), "bashrc"), context.Background()
	os.WriteFile(host, []byte("mine"), 0o600)
	p := filepath.Join(tl.Box.Dir, "a.txt")
	tl.Ask = func(context.Context, string, string) bool {
		os.Remove(p)
		return os.Symlink(host, p) == nil
	}
	for name, call := range map[string]func() Result{
		"write": func() Result { return tl.writeFile(ctx, "a.txt", "evil") },
		"edit":  func() Result { return tl.editFile(ctx, "a.txt", "x", "evil") },
	} {
		os.Remove(p)
		os.WriteFile(p, []byte("x"), 0o600)
		if r := call(); !strings.HasPrefix(r.Out, "(cannot write") {
			t.Errorf("%s: %q", name, r.Out)
		}
		if b, _ := os.ReadFile(host); string(b) != "mine" {
			t.Fatalf("%s went through the link: %q", name, b)
		}
	}
}

func TestReadDoesNotWaitForAPipe(t *testing.T) {
	tl := newFiles(t)
	syscall.Mkfifo(filepath.Join(tl.Box.Dir, "pipe"), 0o600)
	if r := tl.readFile("pipe", 0, 0); r.Out != "(not a plain file)" {
		t.Errorf("read: %q", r.Out)
	}
	if r := tl.editFile(context.Background(), "pipe", "a", "b"); r.Out != "(not a plain file)" {
		t.Errorf("edit: %q", r.Out)
	}
}

func TestReadNumbersLinesAndPages(t *testing.T) {
	tl := newFiles(t)
	p := filepath.Join(tl.Box.Dir, "x.txt")
	os.WriteFile(p, []byte(strings.Repeat("x\n", 250)), 0o644)
	r := tl.readFile("x.txt", 0, 0)
	if !strings.HasPrefix(r.Out, "1\tx\n") || strings.Contains(r.Out, "201\t") || !strings.HasSuffix(r.Out, "(more: offset=201)") || r.Input != "x.txt" {
		t.Fatalf("default read: %q", r.Out[max(0, len(r.Out)-80):])
	}
	if r := tl.readFile("x.txt", 201, 0); !strings.Contains(r.Out, "250\tx") || strings.Contains(r.Out, "more:") {
		t.Fatalf("second page: %q", r.Out)
	}
	os.WriteFile(p, []byte(strings.Repeat(strings.Repeat("y", 100)+"\n", 100)), 0o644)
	if r := tl.readFile("x.txt", 0, 0); utf8.RuneCountInString(r.Out) > MaxOut+100 || !strings.Contains(r.Out, "(more: offset=") {
		t.Fatalf("char cap: %d chars, ends %q", len(r.Out), r.Out[len(r.Out)-40:])
	}
}

func TestReadCutsLongLinesAndBinary(t *testing.T) {
	tl := newFiles(t)
	os.WriteFile(filepath.Join(tl.Box.Dir, "min.js"), []byte(strings.Repeat("a", 1<<20)), 0o644)
	if r := tl.readFile("min.js", 0, 0); utf8.RuneCountInString(r.Out) > 2100 || !strings.Contains(r.Out, "…") {
		t.Fatalf("long line: %d chars", len(r.Out))
	}
	os.WriteFile(filepath.Join(tl.Box.Dir, "bin"), []byte("ELF\x00\x01"), 0o644)
	if r := tl.readFile("bin", 0, 0); !strings.Contains(r.Out, "binary file") {
		t.Fatalf("binary: %q", r.Out)
	}
}

func TestEditNeedsExactlyOneMatch(t *testing.T) {
	tl, ctx := newFiles(t), context.Background()
	p := filepath.Join(tl.Box.Dir, "f.txt")
	os.WriteFile(p, []byte("a a"), 0o644)
	if r := tl.editFile(ctx, "f.txt", "a", "b"); r.Out != "(old text found 2 times: give more context)" {
		t.Fatalf("twice: %q", r.Out)
	}
	if r := tl.editFile(ctx, "f.txt", "zz", "b"); !strings.Contains(r.Out, "found 0 times") {
		t.Fatalf("none: %q", r.Out)
	}
	if b, _ := os.ReadFile(p); string(b) != "a a" {
		t.Fatalf("changed: %q", b)
	}
	if r := tl.editFile(ctx, "f.txt", "a a", "b"); r.Out != "edited f.txt" || r.Ran {
		t.Fatalf("unique: %+v", r)
	}
	if b, _ := os.ReadFile(p); string(b) != "b" {
		t.Fatalf("not edited: %q", b)
	}
}

func TestWriteCreatesFolders(t *testing.T) {
	tl := newFiles(t)
	tl.writeFile(context.Background(), "d/e/f.txt", "hi")
	if b, _ := os.ReadFile(filepath.Join(tl.Box.Dir, "d/e/f.txt")); string(b) != "hi" {
		t.Fatalf("got %q", b)
	}
}

func TestGrepAndGlob(t *testing.T) {
	tl := newFiles(t)
	for name, body := range map[string]string{"a.go": "package a\n", "sub/b.go": "package b\n", "sub/deep/c.txt": "needle\n",
		"big.bin": "needle" + strings.Repeat("z", 2<<20)} {
		os.MkdirAll(filepath.Dir(filepath.Join(tl.Box.Dir, name)), 0o755)
		os.WriteFile(filepath.Join(tl.Box.Dir, name), []byte(body), 0o644)
	}
	if r := tl.grepFiles("needle", ""); r.Out != "sub/deep/c.txt:1: needle" || !r.Ran {
		t.Fatalf("grep: %+v", r)
	}
	if r := tl.globFiles("**/*.go"); r.Out != "a.go\nsub/b.go" {
		t.Fatalf("glob: %q", r.Out)
	}
	if r := tl.grepFiles("(", ""); !strings.HasPrefix(r.Out, "(bad pattern") || r.Ran {
		t.Fatalf("bad pattern: %+v", r)
	}
	if r := tl.globFiles("*.none"); r.Out != "(no matches)" {
		t.Fatalf("no glob match: %q", r.Out)
	}
}

func TestAskGuardsFileWrites(t *testing.T) {
	tl := newFiles(t)
	var tool, input string
	tl.Ask = func(_ context.Context, t, in string) bool { tool, input = t, in; return false }
	if r := tl.writeFile(context.Background(), "f.txt", "x\n"); r.Out != "(not run: the user declined)" {
		t.Fatalf("declined write: %q", r.Out)
	}
	if _, err := os.Stat(filepath.Join(tl.Box.Dir, "f.txt")); err == nil || tool != "write" || !strings.HasPrefix(input, "write f.txt") {
		t.Fatalf("file made or wrong question: %s %q", tool, input)
	}
}

func TestReadOnly(t *testing.T) {
	tl := &Tools{}
	for cmd, want := range map[string]bool{
		"ls -la":                                 true,
		"cat note.txt | base64 -d | head":        true,
		"strings bin && file bin; wc -l a":       true,
		"find . -name '*.txt'":                   true,
		"find . -delete":                         false,
		"sed -n '10,20p' a.go b.go | head":       true,
		"sed -n 5p a":                            true,
		"sed -n '1,5w out' a":                    false,
		"sed -n '1e id' a":                       false,
		"sed -n 5p -i a":                         false,
		"sed -i 5p a":                            false,
		"sed 5p a":                               false,
		"ls -R 2>/dev/null | head 2>&1":          true,
		"grep -r x . 2>/dev/null || true":        true,
		"ls 2>/dev/nullx":                        false,
		"ls 2>/dev/null/../../tmp/x":             false,
		"ls 2>&1 >out":                           false,
		"ls 12>/dev/sda":                         false,
		"ls 2>/dev/null; rm a":                   false,
		"echo hi > out.txt":                      false,
		"cat $(ls)":                              false,
		"python3 solve.py":                       false,
		"sleep 1 & ls":                           false,
		"FOO=1 ls":                               false,
		"grep 'x;rm -rf .' a":                    true, // quoted: text for grep
		"grep -oE '<b>|$(x)' a":                  true,
		"grep \"it's\" a > f; echo 'b'":          false, // a ' in other quotes: not read as a pair
		"grep x\\' a > f; echo 'b'":              false,
		`grep -oE 'src="[^"]+\.js"' a | sort -u`: true,
		`grep -oE '/api/[^"'"'"' <]+' a | sort -u | head -n 200`: true,
		`grep -a -o -E '.{0,300}sh=\{.{0,500}' a | head -n 20`:   true,
		`grep "a|b$" f && sort -t, -k2,3n f`:                     true,
		`grep "$(rm a)" f`:                                       false,
		"grep \"`rm a`\" f":                                      false,
		`grep "x\"; rm a; echo \"" f`:                            true, // one argument
		`grep "x\\"; rm a; echo "y"`:                             false,
		"ls # '\nrm a\n#'":                                       false,
		"ls # it's":                                              false,
		`find .$IFS-delete`:                                      false,
		`find . -name 'x`:                                        false,
		`grep x a | sort | uniq -c | sort -rn`:                   true,
		`uniq a b`:                                               false,
		`sort -o a b`:                                            false,
		`sort -uoa b`:                                            false,
		`sort --compress-prog=./x a`:                             false,
		`sort --out=a b`:                                         false,
		`sort '--output=a' b`:                                    false,
		`file --comp m`:                                          false,
		`'rm' a`:                                                 false,
		`(rm a)`:                                                 false,
		"grep 'a' b > c 'd'":                                     false,
		"find . '-delete'":                                       false,
		"find . -del\"ete\"":                                     false,
		"find . \\-delete":                                       false,
		"find . ${x:--delete}":                                   false,
		"find . {-delete,-print}":                                false,
		"find . $'\\x2ddelete'":                                  false,
		"ls\nrm a":                                               false,
		"file -bi a b":                                           true,
		"file --mime-type a":                                     true,
		"file -bC -m m":                                          false,
		"file -Cm m":                                             false,
		"nm -D a | head":                                         true,
		"nm --plugin ./x.so a":                                   false,
		"nm --plug ./x.so a":                                     false,
		"nm @opts a":                                             false,
		"cat *.txt | wc -l":                                      true,  // cat has no flag that writes
		"sort *":                                                 false, // a file named -oX
		"file *":                                                 false,
		"find *":                                                 false,
		"sed -n 5p *":                                            false,
		"find . -name '*.txt' -o -name \"[ab]?\"":                true,
	} {
		if got := tl.ReadOnly("run_shell", cmd); got != want {
			t.Errorf("ReadOnly(%q) = %v, want %v", cmd, got, want)
		}
	}
	if !tl.ReadOnly("http_request", "curl -s -i -m 20 -X GET http://127.0.0.1/") || tl.ReadOnly("http_request", "curl -s -i -m 20 -X POST http://127.0.0.1/") {
		t.Error("GET is read-only, POST asks")
	}
	for tool, want := range map[string]bool{"read": true, "grep": true, "glob": true, "edit": false, "write": false} {
		if tl.ReadOnly(tool, "x") != want {
			t.Errorf("%s: want %v", tool, want)
		}
	}
}

func TestWriteThroughADanglingLinkIsRefused(t *testing.T) {
	tl, outside := newFiles(t), t.TempDir()
	os.Symlink(filepath.Join(outside, "nothere"), filepath.Join(tl.Box.Dir, "dangle"))
	if r := tl.writeFile(context.Background(), "dangle", "x"); r.Out != "(outside the work folder: use run_shell)" {
		t.Errorf("write through a dangling link: %q", r.Out)
	}
	if _, err := os.Stat(filepath.Join(outside, "nothere")); err == nil {
		t.Fatal("wrote outside through a dangling link")
	}
}

func TestPlanModeOnlyLooks(t *testing.T) {
	tl, ctx := newFiles(t), context.Background()
	tl.Plan = true
	asked := false
	tl.Ask = func(context.Context, string, string) bool { asked = true; return true }
	if r := tl.writeFile(ctx, "f.txt", "x"); r.Out != "(not run: plan mode: only looking. Put this step in the plan or report. What works: read, grep, glob, GET requests, and shell commands made of ls, cat, head, tail, grep, find, sed -n 10,20p, file, stat, strings, jq and the like, without > or $().)" || r.Blocked != "plan mode" || asked {
		t.Fatalf("write in plan mode: %+v, asked %v", r, asked)
	}
	os.WriteFile(filepath.Join(tl.Box.Dir, "x"), []byte("hi\n"), 0o644)
	if r := tl.readFile("x", 0, 0); r.Out != "1\thi" {
		t.Fatalf("read in plan mode: %q", r.Out)
	}
	if _, ok := tl.allowed(ctx, "run_shell", "cat x"); !ok {
		t.Fatal("a read-only command must run in plan mode")
	}
	if _, ok := tl.allowed(ctx, "run_shell", "echo > f"); ok {
		t.Fatal("a command that writes must not run in plan mode")
	}
}

func TestGrepShowsTheMatchInALongLine(t *testing.T) {
	tl := newFiles(t)
	os.WriteFile(filepath.Join(tl.Box.Dir, "app.min.js"), []byte(strings.Repeat("x", 5000)+`apiKey="AKIA-1"`+strings.Repeat("y", 5000)+"\n"), 0o644)
	r := tl.grepFiles("apiKey", "")
	if !strings.Contains(r.Out, `apiKey="AKIA-1"`) || !strings.HasPrefix(r.Out, "app.min.js:1: …x") || !strings.HasSuffix(r.Out, "y…") || len([]rune(r.Out)) > 330 {
		t.Fatalf("grep in a minified file: %q", r.Out)
	}
}

func TestGrepOnTheTrimmedCRDoesNotPanic(t *testing.T) {
	tl := newFiles(t)
	os.WriteFile(filepath.Join(tl.Box.Dir, "dos.txt"), []byte(strings.Repeat("z", 400)+"\r\n"), 0o644)
	if r := tl.grepFiles(`\r$`, ""); !strings.HasPrefix(r.Out, "dos.txt:1: zzz") {
		t.Fatalf("%q", r.Out)
	}
}

func TestAReviewSeesMoreOfAFile(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.go"), []byte(strings.Repeat("0123456789\n", 600)), 0o600) // 6600 chars
	small, big := &Tools{Box: Box{Dir: dir}}, &Tools{Box: Box{Dir: dir, Max: 24000}}
	if out := small.readFile("a.go", 1, 600).Out; !strings.Contains(out, "(more: offset=") {
		t.Fatal("the usual limit is gone")
	}
	if out := big.readFile("a.go", 1, 600).Out; !strings.Contains(out, "600\t0123456789") || strings.Contains(out, "(more:") {
		t.Fatalf("cut at %d chars", len(out))
	}
	long := strings.Repeat("x", 5000)
	if got := small.Box.Limit(long, 0); len(got) > MaxOut+60 || big.Box.Limit(long, 0) != long {
		t.Fatal("Limit doesn't follow Max")
	}
}

// A review may ask a language what it does with a value, and still can't change the folder it reads.
func TestReviewRunsCommandsButWritesNothing(t *testing.T) {
	tl := newTools(t, false)
	sh := func(cmd string) string { return call(tl, "run_shell", map[string]string{"command": cmd}).Out }
	tl.Plan = true
	if out := sh(`python3 -c 'print(6*7)'`); !strings.Contains(out, "plan mode") {
		t.Errorf("plan mode without a review ran it: %s", out)
	}
	tl.Box.Fixed = true
	if out := sh(`cd /tmp && echo 'print(6*7)' > a.py; python3 a.py`); out != "42" {
		t.Errorf("a review's command: %s", out)
	}
	if out := sh(`python3 -c 'open("new","w")'; echo x > new2`); !strings.Contains(out, "Read-only file system") {
		t.Errorf("wrote into the folder: %s", out)
	}
	if m, _ := filepath.Glob(filepath.Join(tl.Box.Dir, "new*")); len(m) > 0 {
		t.Errorf("wrote %v", m)
	}
	tl.Box.Net = true
	if out := sh(`touch x`); !strings.Contains(out, "plan mode") {
		t.Errorf("with a network it ran: %s", out)
	}
}
