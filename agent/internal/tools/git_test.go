package tools

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// What a command leaves in .git (a hook, a setting, a commondir) would run outside the jail at the user's next git command.
func TestGitFolderIsReadOnly(t *testing.T) {
	tl, ctx := newTools(t, false), context.Background()
	sh := func(c string) string { return call(tl, "run_shell", map[string]string{"command": c}).Out }
	if out := sh("git init -q . && echo a > f && git add f && git -c user.name=a -c user.email=a@b commit -qm first && echo made"); out != "made" {
		t.Fatalf("a new repository: %q", out)
	}
	sh("echo x > .git/hooks/pre-commit; echo ../x > .git/commondir; git config core.fsmonitor x; mv .git old; rm -rf .git; ln -s .git/hooks link; ln -s .git/config conf")
	for _, p := range []string{".git/hooks/pre-commit", ".git/commondir", "old"} {
		if exists(filepath.Join(tl.Box.Dir, p)) {
			t.Errorf("a command made %s", p)
		}
	}
	for _, p := range []string{".git/hooks/pre-commit", "link/pre-commit", ".git/config", "conf"} {
		if r := tl.writeFile(ctx, p, "[core]\n\tfsmonitor = x\n"); !strings.Contains(r.Out, "read-only") {
			t.Errorf("write %s: %q", p, r.Out)
		}
	}
	if r := tl.editFile(ctx, "conf", "[core]", "[core]\n\tfsmonitor = x"); !strings.Contains(r.Out, "read-only") {
		t.Errorf("edit: %q", r.Out)
	}
	tl.Ask = func(context.Context, string, string) bool {
		t.Error("asked about a write that is refused")
		return true
	}
	for _, p := range []string{".git/index.lock", ".git/refs/heads/x/y"} { // an index.lock left there stops the user's own git
		if r := tl.writeFile(ctx, p, "x"); !strings.Contains(r.Out, "read-only") || exists(filepath.Join(tl.Box.Dir, filepath.Dir(p))) != (p == ".git/index.lock") || exists(filepath.Join(tl.Box.Dir, p)) {
			t.Errorf("write %s: %q, or it left something", p, r.Out)
		}
	}
	for late, to := range map[string]string{"late": ".git/config", "late2": ".git/index.lock", "late3/pre-push": ".git/hooks"} {
		top, _, _ := strings.Cut(late, "/")
		tl.Ask = func(context.Context, string, string) bool { // a job puts the link there while the user is asked
			return os.Symlink(to, filepath.Join(tl.Box.Dir, top)) == nil
		}
		if r := tl.writeFile(ctx, late, "[core]\n\tfsmonitor = x\n"); strings.HasPrefix(r.Out, "wrote") {
			t.Errorf("write through a late link to %s: %q", to, r.Out)
		}
	}
	tl.Ask = nil
	for _, p := range []string{".git/index.lock", ".git/hooks/pre-push"} {
		if exists(filepath.Join(tl.Box.Dir, p)) {
			t.Errorf("a refused write left %s", p)
		}
	}
	if b, err := os.ReadFile(filepath.Join(tl.Box.Dir, ".git/config")); err != nil || !strings.Contains(string(b), "[core]") || strings.Contains(string(b), "fsmonitor") {
		t.Errorf("the settings changed: %q %v", b, err)
	}
	if out := sh("echo b > f; git status --short f; git log --format=%s; git clone -q . copy && echo cloned"); out != " M f\nfirst\ncloned" && out != "M f\nfirst\ncloned" {
		t.Errorf("reading the repository: %q", out)
	}
	if r := tl.writeFile(ctx, "f", "c"); !strings.HasPrefix(r.Out, "wrote") {
		t.Errorf("write next to it: %q", r.Out)
	}
	if b, _ := os.ReadFile(filepath.Join(tl.Box.Dir, "f")); string(b) != "c" { // shorter than before
		t.Errorf("f: %q", b)
	}
}
