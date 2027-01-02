// Package config is the chat's settings file (~/.osm/config.json): model providers in opencode's shape, so a
// provider block from opencode.json pastes in, the picked model, and what belongs to the target
// (workspace.go). It also asks each provider's server which models it serves (GET {baseURL}/models), which costs no tokens.
package config

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"osm/internal/caido"
	"osm/internal/hooks"
	"osm/internal/mcp"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type Limit struct {
	Context int `json:"context,omitempty"`
}

type Model struct {
	Name  string `json:"name,omitempty"`
	Limit Limit  `json:"limit,omitempty"`
}

type Options struct {
	BaseURL string `json:"baseURL"`
	APIKey  string `json:"apiKey,omitempty"` // literal, "{env:NAME}", or "" (local server)
}

type Provider struct {
	Name    string           `json:"name,omitempty"`
	Options Options          `json:"options"`
	Models  map[string]Model `json:"models,omitempty"`
}

type Config struct {
	Model         string                `json:"model,omitempty"`    // "provider/model-id"
	Fallback      []string              `json:"fallback,omitempty"` // models that take over, in this order, when Model fails (/fallback)
	Provider      map[string]Provider   `json:"provider,omitempty"`
	Hooks         hooks.Hooks           `json:"hooks,omitempty"`         // the user's scripts around tool calls
	MCP           map[string]mcp.Server `json:"mcp,omitempty"`           // MCP servers, started when a job loads their tools
	Caido         *caido.Config         `json:"caido,omitempty"`         // the user's Caido (/caido)
	NoUpdateCheck bool                  `json:"noUpdateCheck,omitempty"` // don't ask the git origin for a newer osm when the chat opens
	Workspace     string                `json:"workspace,omitempty"`     // the one opened last
	Mission       string                `json:"mission,omitempty"`       // osm starts with this one and doesn't ask (/mission NAME default)
	NoCards       bool                  `json:"noCards,omitempty"`       // don't open the browser for the missions when osm starts: the list in the terminal is enough
	AtOnce        int                   `json:"agentsAtOnce,omitempty"`  // helper agents working at the same time (/agents max N); 0 = 4

	Target        // of the open workspace; without one, config.json itself holds it
	open   string // that workspace
}

const (
	defaultScope   = "127.0.0.0/8,::1,localhost"
	defaultContext = 16384
)

// Default: one local llama-server on the port the one-shot CLI uses.
func Default() *Config {
	return &Config{Target: Target{Scope: defaultScope}, Provider: map[string]Provider{
		"local": {Name: "local llama-server", Options: Options{BaseURL: "http://127.0.0.1:8090/v1"}}}}
}

// Load reads path and the workspace this process works in: $OSM_WORKSPACE, else the one opened last.
func Load(path string) (*Config, error) { return LoadIn(path, os.Getenv(WorkspaceEnv)) }

// LoadIn reads path and a workspace ("" = the one opened last). A missing file gives Default() and writes nothing. A
// file that doesn't parse is an error, so the caller never saves over the user's providers.
func LoadIn(path, workspace string) (*Config, error) {
	c := &Config{}
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		c = Default()
	} else if err != nil {
		return nil, err
	} else if err := json.Unmarshal(b, c); err != nil {
		return nil, fmt.Errorf("%s: %v (plain JSON only: no comments or trailing commas)", path, err)
	}
	if name := cmp.Or(workspace, c.Workspace); name != "" {
		if err := c.loadTarget(path, name, workspace != ""); err != nil {
			return nil, err
		}
	}
	if len(c.Provider) == 0 {
		c.Provider = Default().Provider
	}
	if c.Scope == "" {
		c.Scope = defaultScope
	}
	return c, nil
}

// Save writes the settings, and those of the open workspace to its own file.
func (c *Config) Save(path string) error {
	out := *c
	if c.open != "" {
		if err := write(targetFile(path, c.open), c.Target); err != nil {
			return err
		}
		out.Target = Target{}
	}
	return write(path, out)
}

// write is atomic (temp file + rename) and owner-only: the files can hold API keys and logins.
func write(path string, v any) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".config-*.json") // created 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(append(b, '\n')); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// Update applies change to the file as it is now, not to a copy read earlier: another osm, or your editor, may have
// changed it since. A file that no longer parses is an error and stays as it is.
// shortcut: no lock, so two osm saving in the same few milliseconds can still lose one; add flock if that happens.
func Update(path string, change func(*Config)) error {
	c, err := Load(path)
	if err != nil {
		return err
	}
	change(c)
	return c.Save(path)
}

// Key resolves the API key: "{env:NAME}" reads $NAME (an error if unset, rather than a bare 401 later).
func (p Provider) Key() (string, error) {
	k := p.Options.APIKey
	if name, ok := strings.CutPrefix(k, "{env:"); ok && strings.HasSuffix(name, "}") {
		name = strings.TrimSuffix(name, "}")
		if v := os.Getenv(name); v != "" {
			return v, nil
		}
		return "", fmt.Errorf("$%s is not set", name)
	}
	return k, nil
}

// Current is the picked model: provider name, model id ("" = whatever the server loaded), the provider, and the
// context window to compact for (the model's limit.context, else 16384).
func (c *Config) Current() (prov, id string, p Provider, ctx int, err error) {
	prov, id, _ = strings.Cut(c.Model, "/")
	if prov == "" {
		prov = "local"
		if _, ok := c.Provider[prov]; !ok {
			for _, name := range names(c) {
				prov = name
				break
			}
		}
	}
	p, ok := c.Provider[prov]
	if !ok {
		return "", "", Provider{}, 0, fmt.Errorf("model %q: no provider %q in the config", c.Model, prov)
	}
	ctx = p.Models[id].Limit.Context
	if ctx == 0 {
		ctx = defaultContext
	}
	return prov, id, p, ctx, nil
}

func names(c *Config) []string {
	var ns []string
	for n := range c.Provider {
		ns = append(ns, n)
	}
	sort.Strings(ns)
	return ns
}

// freeRouter is OpenRouter's id for "any free model that is up": it outlives the single free models, so it comes first.
const freeRouter = "openrouter/free"

// Entry is one pickable model. Offline: the provider's server didn't answer (an Entry with no ID stands for a
// provider that is offline and lists no models).
type Entry struct {
	Provider, ID, Name, URL string
	Context                 int
	Offline                 bool
	Why                     string // Offline: what went wrong
	Free                    bool   // OpenRouter's free models: rate-limited, and their hosts may log what they are sent
	New                     bool   // a local server found on a usual port (Presets), not in the config yet
}

// Discover asks every provider, in parallel and for at most 2 s each, which models it serves, and merges them with
// the configured ones; local servers that answer on a usual port join as New. Sorted by provider, free models first, then id.
func Discover(ctx context.Context, c *Config, hc *http.Client) []Entry {
	if hc == nil {
		hc = http.DefaultClient
	}
	var mu sync.Mutex
	var out []Entry
	var wg sync.WaitGroup
	ask := func(name string, p Provider, found bool) {
		defer wg.Done()
		ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		served, err := serves(ctx, hc, p)
		ok, why := err == nil, ""
		if !ok {
			why = err.Error()
		}
		var es []Entry
		seen := map[string]bool{}
		for id, m := range p.Models {
			seen[id] = true
			es = append(es, Entry{Provider: name, ID: id, Name: m.Name, Context: m.Limit.Context, Offline: !ok, Why: why})
		}
		for _, e := range served {
			if !seen[e.ID] {
				seen[e.ID] = true
				e.Provider, e.New = name, found
				es = append(es, e)
			}
		}
		if !ok && len(es) == 0 && !found {
			es = []Entry{{Provider: name, Offline: true, Why: why}}
		}
		for i := range es {
			es[i].URL = p.Options.BaseURL
			es[i].Free = es[i].ID == freeRouter || strings.HasSuffix(es[i].ID, ":free")
		}
		mu.Lock()
		out = append(out, es...)
		mu.Unlock()
	}
	urls := map[string]bool{}
	for _, name := range names(c) {
		urls[strings.TrimSuffix(c.Provider[name].Options.BaseURL, "/")] = true
		wg.Add(1)
		go ask(name, c.Provider[name], false)
	}
	for _, pr := range Presets { // local servers on their usual ports: a model started there shows up unconfigured
		if _, named := c.Provider[pr.Name]; pr.KeyEnv == "" && !named && !urls[strings.TrimSuffix(pr.BaseURL, "/")] {
			wg.Add(1)
			go ask(pr.Name, Provider{Options: Options{BaseURL: pr.BaseURL}}, true)
		}
	}
	wg.Wait()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Provider != out[j].Provider {
			return out[i].Provider < out[j].Provider
		}
		if out[i].Free != out[j].Free {
			return out[i].Free
		}
		if out[i].Free && (out[i].ID == freeRouter) != (out[j].ID == freeRouter) {
			return out[i].ID == freeRouter
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// ServerWindow asks a llama-server for its context window per request slot (GET {origin}/props, no tokens);
// 0 if the server doesn't say (hosted APIs: set limit.context in the config instead).
func ServerWindow(ctx context.Context, p Provider, hc *http.Client) int {
	var r struct {
		Settings struct {
			NCtx int `json:"n_ctx"`
		} `json:"default_generation_settings"`
	}
	if serverGet(ctx, p, hc, "/props", &r) != nil {
		return 0
	}
	return r.Settings.NCtx
}

// HostTools: the server is a llama-server started with --tools, whose POST /tools runs shell commands on its host
// for anyone who can reach it. A jail that shares the network could then escape through it.
func HostTools(ctx context.Context, p Provider, hc *http.Client) bool {
	var list []any
	return serverGet(ctx, p, hc, "/tools", &list) == nil
}

// serverGet decodes GET {origin}{path} (origin: the base URL without /v1) into v; no tokens, 2 s timeout.
func serverGet(ctx context.Context, p Provider, hc *http.Client, path string, v any) error {
	if hc == nil {
		hc = http.DefaultClient
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	origin := strings.TrimSuffix(strings.TrimSuffix(p.Options.BaseURL, "/"), "/v1")
	req, err := http.NewRequestWithContext(ctx, "GET", origin+path, nil)
	if err != nil {
		return err
	}
	if key, err := p.Key(); err == nil && key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(v)
}

// Serves: the model ids a provider lists; ok=false if it is unreachable, slow or refuses (/doctor).
func Serves(ctx context.Context, p Provider) (ids []string, ok bool) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	ms, err := serves(ctx, http.DefaultClient, p)
	for _, m := range ms {
		ids = append(ids, m.ID)
	}
	return ids, err == nil
}

// serves: the models a provider lists (GET {baseURL}/models), with a name and context window where it gives them.
func serves(ctx context.Context, hc *http.Client, p Provider) (models []Entry, err error) {
	key, err := p.Key()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, "GET", strings.TrimSuffix(p.Options.BaseURL, "/")+"/models", nil)
	if err != nil {
		return nil, errors.New("not a usable address")
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, errors.New("offline")
	}
	defer resp.Body.Close()
	var r struct {
		Data []struct {
			ID, Name      string // Name: OpenRouter's
			DisplayName   string `json:"display_name"`     // Anthropic's
			MaxInput      int    `json:"max_input_tokens"` // Anthropic's window
			ContextLength int    `json:"context_length"`   // OpenRouter's window
		} `json:"data"`
	}
	switch {
	case resp.StatusCode == 401 || resp.StatusCode == 403:
		return nil, fmt.Errorf("%s, HTTP %d", map[bool]string{true: "needs a key", false: "key refused"}[key == ""], resp.StatusCode)
	case resp.StatusCode != 200:
		return nil, fmt.Errorf("no model list there, HTTP %d", resp.StatusCode)
	case json.NewDecoder(resp.Body).Decode(&r) != nil:
		return nil, errors.New("no model list there")
	}
	for _, m := range r.Data {
		if m.ID != "" {
			models = append(models, Entry{ID: m.ID, Name: cmp.Or(m.DisplayName, m.Name), Context: cmp.Or(m.MaxInput, m.ContextLength)})
		}
	}
	return models, nil
}

// Check asks a provider for its models before it is saved: how many it serves, or why that failed.
func Check(ctx context.Context, p Provider) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ms, err := serves(ctx, http.DefaultClient, p)
	if err == nil && strings.Contains(p.Options.BaseURL, "openrouter.ai/") { // its model list is public: /key tells a wrong key
		p.Options.BaseURL = strings.TrimSuffix(p.Options.BaseURL, "/")
		if err = serverGet(ctx, p, nil, "/v1/key", &struct{}{}); err != nil {
			return 0, fmt.Errorf("key not accepted, %v", err)
		}
	}
	return len(ms), err
}
