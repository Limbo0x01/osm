package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"osm/internal/tools"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Target is what osm keeps for one target. It is a workspace's own file, ~/.osm/workspaces/NAME/target.json; before
// the first workspace is made, it is a part of config.json.
type Target struct {
	Kind     string                   `json:"kind,omitempty"`     // its mission, an ID of tools.Missions; "" = made before osm asked
	Platform string                   `json:"platform,omitempty"` // who manages the bug bounty program
	Scope    string                   `json:"scope,omitempty"`
	Map      string                   `json:"map,omitempty"`       // whose map came in through Import, before the scope named anything
	Accounts map[string]tools.Account `json:"accounts,omitempty"`  // test accounts on the target (/accounts)
	Headers  map[string]string        `json:"headers,omitempty"`   // sent with every request, as the program asks (/rules)
	Rate     int                      `json:"rate,omitempty"`      // requests a second the program allows; 0 = no limit (/rules)
	OneBug   bool                     `json:"oneBug,omitempty"`    // stop testing an application at its first bug (/rules onebug)
	Guess    bool                     `json:"guess,omitempty"`     // osm may ask for usual addresses that nothing links to (/rules guess)
	Done     map[string]string        `json:"done,omitempty"`      // host -> the bug that ended testing there
	Notes    []string                 `json:"ruleNotes,omitempty"` // the program's rules in words, told to the agent (/rules note)
	Callback tools.Callback           `json:"callback,omitempty"`  // where a target's server can reach osm (/rules callback)
}

// WorkspaceEnv names the workspace this process works in, whatever another osm opened last. The osm processes it
// starts inherit it.
const WorkspaceEnv = "OSM_WORKSPACE"

var workspaceRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func workspaceDir(path, name string) string {
	return filepath.Join(filepath.Dir(path), "workspaces", name)
}

func targetFile(path, name string) string {
	return filepath.Join(workspaceDir(path, name), "target.json")
}

// Workspaces lists them by name.
func Workspaces(path string) (names []string) {
	files, _ := filepath.Glob(targetFile(path, "*"))
	for _, f := range files {
		names = append(names, filepath.Base(filepath.Dir(f)))
	}
	return names
}

// Open is the workspace these settings are of, "" for none.
func (c *Config) Open() string { return c.open }

// Focus is what the open workspace is for; "" without one.
func (c *Config) Focus() string {
	if c.open == "" || tools.MissionOf(c.Kind) != nil {
		return c.Kind
	}
	return tools.Bounty
}

// Take has c work on o's target from now on; the model and the rest stay c's.
func (c *Config) Take(o *Config) { c.Target, c.open = o.Target, o.open }

// NotesFile holds the notes of the open workspace.
func (c *Config) NotesFile(path string) string {
	if c.open == "" {
		return filepath.Join(filepath.Dir(path), "memory", "notes.md")
	}
	return filepath.Join(workspaceDir(path, c.open), "notes.md")
}

// loadTarget puts the settings of a workspace in the place of config.json's. named: the user named it, so it must
// exist. The last one opened may be gone: then its scope is this machine only.
func (c *Config) loadTarget(path, name string, named bool) error {
	if !workspaceRE.MatchString(name) {
		return badName(name)
	}
	c.open, c.Target = name, Target{}
	b, err := os.ReadFile(targetFile(path, name))
	if errors.Is(err, fs.ErrNotExist) {
		if !named {
			return nil
		}
		have := "none yet"
		if l := Workspaces(path); len(l) > 0 {
			have = strings.Join(l, ", ")
		}
		return fmt.Errorf("no workspace %s (there are: %s). /workspace new %s in the chat makes it", name, have, name)
	}
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, &c.Target); err != nil {
		return fmt.Errorf("%s: %v", targetFile(path, name), err)
	}
	return nil
}

// Free says why a new workspace can't have this name; nil: it can.
func Free(path, name string) error {
	if !workspaceRE.MatchString(name) {
		return badName(name)
	}
	if _, err := os.Stat(targetFile(path, name)); err == nil {
		return fmt.Errorf("there is a workspace %s already", name)
	}
	return nil
}

func badName(name string) error {
	return fmt.Errorf("%q can't be a workspace's name: letters, digits, dots, - and _ only, at most 64", name)
}

// Create makes a workspace. The first one takes over the target that config.json had, and the notes; every later one
// starts with this machine as its scope.
func Create(path, name, kind, platform string) error {
	c, err := Load(path)
	if err != nil {
		return err
	}
	if err := Free(path, name); err != nil {
		return err
	}
	old := c.NotesFile(path)
	first := c.open == "" && len(Workspaces(path)) == 0
	if !first {
		c.Target = Target{Scope: defaultScope}
	}
	c.open, c.Kind, c.Platform = name, kind, platform
	if err := c.Save(path); err != nil || !first {
		return err
	}
	if err := os.Rename(old, c.NotesFile(path)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// Use has this process work in a workspace, and the next osm too unless it names another.
func Use(path, name string) error {
	c, err := LoadIn(path, name)
	if err != nil {
		return err
	}
	c.Workspace = name
	if err := c.Save(path); err != nil {
		return err
	}
	return os.Setenv(WorkspaceEnv, name)
}

// Remove deletes a workspace: its scope, rules, accounts and notes.
func Remove(path, name string) error {
	if !slices.Contains(Workspaces(path), name) {
		return fmt.Errorf("no workspace %s", name)
	}
	return os.RemoveAll(workspaceDir(path, name))
}
