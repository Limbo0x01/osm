package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func buildFake(t *testing.T) string {
	bin := filepath.Join(t.TempDir(), "fakemcp")
	if out, err := exec.Command("go", "build", "-o", bin, "osm/internal/mcp/fakemcp").CombinedOutput(); err != nil {
		t.Fatalf("build fakemcp: %v\n%s", err, out)
	}
	return bin
}

func names(ts []Tool) string {
	var n []string
	for _, t := range ts {
		n = append(n, t.Name)
	}
	return strings.Join(n, ",")
}

func TestStdioSkipsLogLines(t *testing.T) {
	log := filepath.Join(t.TempDir(), "log")
	t.Setenv("FAKEMCP_LOG", log)
	ctx := context.Background()
	c, err := Connect(ctx, Server{Command: []string{buildFake(t)}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if names(c.Tools) != "echo,slow,pic" || !c.Tools[0].Annotations.ReadOnlyHint || c.Tools[2].Annotations.ReadOnlyHint {
		t.Fatalf("tools %+v", c.Tools)
	}
	if out, err := c.Call(ctx, "echo", json.RawMessage(`{"a":1}`)); err != nil || !strings.Contains(out, `"a":1`) {
		t.Fatalf("echo %q %v", out, err)
	}
	if out, err := c.Call(ctx, "pic", nil); err != nil || out != "[image]" {
		t.Fatalf("pic %q %v", out, err)
	}
	b, _ := os.ReadFile(log)
	if got := strings.Fields(string(b)); strings.Join(got, " ") != "initialize notifications/initialized tools/list reply:srv1 tools/list tools/call tools/call" {
		t.Fatalf("the server saw %q", got)
	}
}

func TestConnectFailsWithTheServersError(t *testing.T) {
	start := time.Now()
	_, err := Connect(context.Background(), Server{Command: []string{"sh", "-c", "echo boom >&2; exit 1"}})
	if err == nil || !strings.Contains(err.Error(), "boom") || time.Since(start) > 5*time.Second {
		t.Fatalf("err %v after %v", err, time.Since(start))
	}
}

func TestCallStopsOnCancel(t *testing.T) {
	c, err := Connect(context.Background(), Server{Command: []string{buildFake(t)}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := c.Call(ctx, "slow", nil); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 2*time.Second {
		t.Fatalf("slow: %v after %v", err, time.Since(start))
	}
	if out, err := c.Call(context.Background(), "echo", json.RawMessage(`{"b":2}`)); err != nil || !strings.Contains(out, `"b":2`) {
		t.Fatalf("echo after a cancelled call: %q %v", out, err)
	}
}

func TestHTTPSessionAndSSE(t *testing.T) {
	var mu sync.Mutex
	var sessions []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Name string `json:"name"`
			} `json:"params"`
		}
		json.NewDecoder(r.Body).Decode(&m)
		mu.Lock()
		sessions = append(sessions, r.Header.Get("Mcp-Session-Id"))
		mu.Unlock()
		switch {
		case m.Method == "initialize":
			w.Header().Set("Mcp-Session-Id", "s-123")
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-06-18"}}`, m.ID)
		case m.ID == nil:
			w.WriteHeader(http.StatusAccepted)
		case m.Method == "tools/list":
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\n")
			fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":%s,\n", m.ID) // one event over two data lines
			fmt.Fprint(w, "data: \"result\":{\"tools\":[{\"name\":\"send\",\"inputSchema\":{\"type\":\"object\"}}]}}\n\n")
		case m.Params.Name == "boom":
			http.Error(w, "server fell over", http.StatusInternalServerError)
		default:
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"sent"}],"isError":true}}`, m.ID)
		}
	}))
	defer srv.Close()
	ctx := context.Background()
	c, err := Connect(ctx, Server{URL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if names(c.Tools) != "send" {
		t.Fatalf("tools %+v", c.Tools)
	}
	if out, err := c.Call(ctx, "send", nil); err != nil || out != "(tool error) sent" {
		t.Fatalf("send %q %v", out, err)
	}
	if _, err := c.Call(ctx, "boom", nil); err == nil || !strings.Contains(err.Error(), "500") {
		t.Fatalf("boom: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if sessions[0] != "" || sessions[1] != "s-123" || sessions[len(sessions)-1] != "s-123" {
		t.Fatalf("session ids sent %q", sessions)
	}
}

func TestServerAsOtherAgentsWriteIt(t *testing.T) {
	want := Server{Command: []string{"npx", "-y", "x", "mcp"}, Env: map[string]string{"A": "b"}}
	for _, in := range []string{`{"command":["npx","-y","x","mcp"],"env":{"A":"b"}}`,
		`{"type":"stdio","command":"npx","args":["-y","x","mcp"],"env":{"A":"b"}}`,
		`{"type":"local","command":["npx","-y","x","mcp"],"environment":{"A":"b"},"enabled":true}`} {
		var s Server
		if err := json.Unmarshal([]byte(in), &s); err != nil || !reflect.DeepEqual(s, want) {
			t.Errorf("%s: %+v %v", in, s, err)
		}
	}
	b, _ := json.Marshal(want)
	var back Server
	if json.Unmarshal(b, &back); !reflect.DeepEqual(back, want) {
		t.Errorf("saved as %s", b)
	}
	log := filepath.Join(t.TempDir(), "log")
	c, err := Connect(context.Background(), Server{Command: []string{buildFake(t)}, Env: map[string]string{"FAKEMCP_LOG": log}, Hide: []string{"sl*"}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if b, _ := os.ReadFile(log); !strings.Contains(string(b), "initialize") {
		t.Error("the server didn't get its environment")
	}
	if got := names(c.Tools); strings.Contains(got, "slow") || !strings.Contains(got, "echo") {
		t.Errorf("tools: %s", got)
	}
}

func TestServerGetsNoKeysOfOthers(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "sk-other")
	t.Setenv("GITHUB_TOKEN", "gh-other")
	t.Setenv("SHODAN_API_KEY", "its-own")
	s := Server{Env: map[string]string{"SHODAN_API_KEY": "{env:SHODAN_API_KEY}", "MODE": "x", "NONE_KEY": "{env:NOT_SET_HERE}"}}
	env := strings.Join(environ(s.Env), "\n")
	if strings.Contains(env, "other") || strings.Contains(env, "{env:") || !strings.Contains(env, "SHODAN_API_KEY=its-own") || !strings.Contains(env, "MODE=x") || !strings.Contains(env, "PATH=") {
		t.Fatalf("environment: %s", env)
	}
	if got := s.Secrets(); len(got) != 1 || got[0] != "its-own" {
		t.Fatalf("secrets: %q", got)
	}
}
