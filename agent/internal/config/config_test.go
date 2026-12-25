package config

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"osm/internal/hooks"
	"osm/internal/mcp"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestMissingFileIsDefault(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".osm", "config.json")
	c, err := Load(path)
	if err != nil || c.Provider["local"].Options.BaseURL != "http://127.0.0.1:8090/v1" || c.Scope != "127.0.0.0/8,::1,localhost" {
		t.Fatalf("got %+v %v", c, err)
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("Load must not create the file")
	}
}

func TestSaveIsPrivateAndRoundTrips(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".osm", "config.json")
	c := Default()
	c.Model = "qwen4/qwen4-35b-a3b"
	c.Provider["qwen4"] = Provider{Name: "Qwen4", Options: Options{BaseURL: "http://127.0.0.1:8091/v1", APIKey: "{env:X}"},
		Models: map[string]Model{"qwen4-35b-a3b": {Name: "Qwen4-35B", Limit: Limit{Context: 32768}}}}
	if err := c.Save(path); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
	if st, _ := os.Stat(filepath.Dir(path)); st.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v", st.Mode().Perm())
	}
	back, err := Load(path)
	if err != nil || !reflect.DeepEqual(back, c) {
		t.Fatalf("round trip: %+v %v", back, err)
	}
}

func TestBadJSONIsAnErrorNamingTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	os.WriteFile(path, []byte(`{"model": "x", // a comment pasted from opencode.jsonc
}`), 0o600)
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), path) {
		t.Fatalf("got %v", err)
	}
}

func TestEnvKey(t *testing.T) {
	p := Provider{Options: Options{APIKey: "{env:OSM_TEST_KEY}"}}
	t.Setenv("OSM_TEST_KEY", "k1")
	if k, err := p.Key(); k != "k1" || err != nil {
		t.Fatalf("got %q %v", k, err)
	}
	os.Unsetenv("OSM_TEST_KEY")
	if _, err := p.Key(); err == nil || err.Error() != "$OSM_TEST_KEY is not set" {
		t.Fatalf("got %v", err)
	}
	if k, _ := (Provider{Options: Options{APIKey: "literal"}}).Key(); k != "literal" {
		t.Fatalf("literal key: %q", k)
	}
}

func TestCurrent(t *testing.T) {
	c := Default()
	c.Provider["qwen4"] = Provider{Options: Options{BaseURL: "u"}, Models: map[string]Model{"qwen4-35b-a3b": {Limit: Limit{Context: 32768}}}}
	c.Model = "qwen4/qwen4-35b-a3b"
	if prov, id, _, ctx, err := c.Current(); prov != "qwen4" || id != "qwen4-35b-a3b" || ctx != 32768 || err != nil {
		t.Fatalf("got %s %s %d %v", prov, id, ctx, err)
	}
	c.Model = ""
	if prov, id, p, ctx, err := c.Current(); prov != "local" || id != "" || ctx != 16384 || p.Options.BaseURL == "" || err != nil {
		t.Fatalf("default: %s %q %d %v", prov, id, ctx, err)
	}
	c.Model = "nope/x"
	if _, _, _, _, err := c.Current(); err == nil {
		t.Fatal("unknown provider must be an error")
	}
}

func TestDiscoverMergesAndMarksOffline(t *testing.T) {
	a := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models" || r.Header.Get("Authorization") != "Bearer k" {
			http.Error(w, "no", 401)
			return
		}
		w.Write([]byte(`{"object":"list","data":[{"id":"m1"},{"id":"m2"}]}`))
	}))
	defer a.Close()
	hang := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}))
	defer hang.Close()
	c := &Config{Provider: map[string]Provider{
		"a": {Options: Options{BaseURL: a.URL + "/v1", APIKey: "k"}, Models: map[string]Model{"m1": {Name: "M one"}}},
		"b": {Options: Options{BaseURL: hang.URL + "/v1"}},
	}}
	old := Presets
	defer func() { Presets = old }()
	Presets = nil // not this machine's local servers
	start := time.Now()
	got := Discover(context.Background(), c, nil)
	if time.Since(start) > 3*time.Second {
		t.Fatalf("discovery took %v", time.Since(start))
	}
	want := []Entry{{Provider: "a", ID: "m1", Name: "M one", URL: a.URL + "/v1"}, {Provider: "a", ID: "m2", URL: a.URL + "/v1"},
		{Provider: "b", Offline: true, Why: "offline", URL: hang.URL + "/v1"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
}

func TestServerWindow(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/props" {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(`{"default_generation_settings":{"n_ctx":131072},"total_slots":1}`))
	}))
	defer srv.Close()
	if n := ServerWindow(context.Background(), Provider{Options: Options{BaseURL: srv.URL + "/v1"}}, nil); n != 131072 {
		t.Fatalf("llama-server window %d", n)
	}
	none := httptest.NewServer(http.NotFoundHandler()) // a hosted API has no /props
	defer none.Close()
	if n := ServerWindow(context.Background(), Provider{Options: Options{BaseURL: none.URL + "/v1"}}, nil); n != 0 {
		t.Fatalf("unknown window must be 0, got %d", n)
	}
}

func TestHostTools(t *testing.T) {
	open := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/tools" {
			w.Write([]byte(`[{"name":"exec_shell_command"}]`))
			return
		}
		http.NotFound(w, r)
	}))
	defer open.Close()
	closed := httptest.NewServer(http.NotFoundHandler())
	defer closed.Close()
	if !HostTools(context.Background(), Provider{Options: Options{BaseURL: open.URL + "/v1"}}, nil) {
		t.Fatal("llama-server with --tools not detected")
	}
	if HostTools(context.Background(), Provider{Options: Options{BaseURL: closed.URL + "/v1"}}, nil) {
		t.Fatal("a server without /tools flagged")
	}
}

func TestPresetsAreUsable(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range Presets {
		if p.Name == "" || strings.ContainsAny(p.Name, "/ ") || seen[p.Name] {
			t.Fatalf("bad or duplicate name %q", p.Name)
		}
		seen[p.Name] = true
		local := strings.HasPrefix(p.BaseURL, "http://127.0.0.1:")
		if !local && !strings.HasPrefix(p.BaseURL, "https://") || local != (p.KeyEnv == "") {
			t.Fatalf("%s: hosted needs https and a key variable, local neither: %+v", p.Name, p)
		}
	}
	if !seen["anthropic"] || !seen["openai"] || !seen["openrouter"] || !seen["ollama"] {
		t.Fatal("a main provider is missing")
	}
}

func TestDiscoverReadsNamesAndWindows(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"data":[{"id":"claude-x","display_name":"Claude X","max_input_tokens":200000},{"id":"or/y","name":"Y","context_length":32768}]}`))
	}))
	defer srv.Close()
	old := Presets
	defer func() { Presets = old }()
	Presets = nil
	got := Discover(context.Background(), &Config{Provider: map[string]Provider{"p": {Options: Options{BaseURL: srv.URL}}}}, nil)
	want := []Entry{{Provider: "p", ID: "claude-x", Name: "Claude X", Context: 200000, URL: srv.URL}, {Provider: "p", ID: "or/y", Name: "Y", Context: 32768, URL: srv.URL}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
}

func TestDiscoverFindsLocalServersOnTheirUsualPorts(t *testing.T) {
	serve := func(id string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(`{"data":[{"id":"` + id + `"}]}`))
		}))
	}
	glim, known := serve("muse-glimmer-1.5"), serve("q")
	defer glim.Close()
	defer known.Close()
	ctfd := httptest.NewServer(http.NotFoundHandler()) // answers, serves no models (CTFd on 8080)
	defer ctfd.Close()
	old := Presets
	defer func() { Presets = old }()
	Presets = []Preset{{Name: "local-a", BaseURL: glim.URL + "/v1"}, {Name: "local-b", BaseURL: ctfd.URL + "/v1"},
		{Name: "local-c", BaseURL: "http://127.0.0.1:1/v1"}, {Name: "local-d", BaseURL: known.URL + "/v1"},
		{Name: "mine", BaseURL: glim.URL + "/v2"}, {Name: "hosted", BaseURL: glim.URL + "/v3", KeyEnv: "X_KEY"}}
	c := &Config{Provider: map[string]Provider{"mine": {Options: Options{BaseURL: known.URL + "/v1/"}}}}
	got := Discover(context.Background(), c, nil)
	want := []Entry{{Provider: "local-a", ID: "muse-glimmer-1.5", URL: glim.URL + "/v1", New: true},
		{Provider: "mine", ID: "q", URL: known.URL + "/v1/"}}
	if !reflect.DeepEqual(got, want) { // a found local server joins once; no models, hosted, configured name or URL: not
		t.Fatalf("got %+v", got)
	}
}

func TestConfigKeepsHooks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	c := Default()
	c.Hooks = hooks.Hooks{"before": {{Tool: "run_shell", Run: "~/bin/check.sh"}}, "after": {{Tool: "*", Run: "tee -a log"}}}
	if err := c.Save(path); err != nil {
		t.Fatal(err)
	}
	if back, err := Load(path); err != nil || !reflect.DeepEqual(back.Hooks, c.Hooks) {
		t.Fatalf("hooks %+v %v", back.Hooks, err)
	}
}

func TestConfigKeepsMCP(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	c := Default()
	c.MCP = map[string]mcp.Server{"burp": {URL: "http://127.0.0.1:9876/mcp"}, "ida": {Command: []string{"uv", "run", "idalib-mcp", "--stdio"}}}
	if err := c.Save(path); err != nil {
		t.Fatal(err)
	}
	if back, err := Load(path); err != nil || !reflect.DeepEqual(back.MCP, c.MCP) {
		t.Fatalf("mcp %+v %v", back.MCP, err)
	}
}

func TestUpdateKeepsOthersChanges(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	Default().Save(path)
	Update(path, func(c *Config) {
		c.Provider["paid"] = Provider{Options: Options{BaseURL: "https://x/v1", APIKey: "KEY"}}
	})
	if err := Update(path, func(c *Config) { c.Scope = "10.0.0.0/8" }); err != nil {
		t.Fatal(err)
	}
	if c, _ := Load(path); c.Scope != "10.0.0.0/8" || c.Provider["paid"].Options.APIKey != "KEY" {
		t.Fatalf("lost a change: %+v", c)
	}
	os.WriteFile(path, []byte("{broken"), 0o600)
	if err := Update(path, func(*Config) {}); err == nil {
		t.Fatal("wrote over a file it couldn't read")
	}
	if b, _ := os.ReadFile(path); string(b) != "{broken" {
		t.Fatalf("file changed: %s", b)
	}
}

func TestFreeModelsComeFirst(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"data":[{"id":"a/paid"},{"id":"b/x:free"},{"id":"openrouter/free"},{"id":"a/y:free"}]}`))
	}))
	defer srv.Close()
	old := Presets
	defer func() { Presets = old }()
	Presets = nil
	var got []string
	for _, e := range Discover(context.Background(), &Config{Provider: map[string]Provider{"p": {Options: Options{BaseURL: srv.URL}}}}, nil) {
		if e.Free != (e.ID != "a/paid") {
			t.Fatalf("free: %+v", e)
		}
		got = append(got, e.ID)
	}
	if want := []string{"openrouter/free", "a/y:free", "b/x:free", "a/paid"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
}

// OpenRouter lists its models to anyone, so the list alone says nothing about the key.
func TestCheckRefusesAWrongOpenRouterKey(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/openrouter.ai/v1/key" && r.Header.Get("Authorization") != "Bearer good" {
			w.WriteHeader(401)
			return
		}
		w.Write([]byte(`{"data":[{"id":"openrouter/free"}]}`))
	}))
	defer srv.Close()
	for key, ok := range map[string]bool{"good": true, "bad": false} {
		_, err := Check(context.Background(), Provider{Options: Options{BaseURL: srv.URL + "/openrouter.ai/v1", APIKey: key}})
		if (err == nil) != ok {
			t.Fatalf("key %s: %v", key, err)
		}
	}
}
