// Package mcp is a small Model Context Protocol client: tools only, over stdio (newline-delimited JSON-RPC) or
// streamable HTTP (a POST answered with JSON or an event stream).
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const protocol = "2025-06-18"

// Server is one entry of config.json's "mcp": a URL, or a command to start.
type Server struct {
	URL     string   `json:"url,omitempty"`
	Command []string `json:"command,omitempty"`
	// Env is added to osm's own environment for the command, which goes without its keys (see environ):
	// "HOPPER_LAUNCHER_PATH": "/opt/...", "SHODAN_API_KEY": "{env:SHODAN_API_KEY}"
	Env map[string]string `json:"env,omitempty"`
	// Hide keeps tools away from the model, by name or pattern: "*gdb*"
	Hide []string `json:"hide,omitempty"`
	// About says in a line what the server is for; osm keeps what the server says of itself when it is empty
	About string `json:"about,omitempty"`
	Off   bool   `json:"off,omitempty"` // kept in config.json, but not used
	// Hearsay: its answers are what others say (Shodan, VirusTotal), so they are no evidence about the target,
	// and it may be asked about any host: it sends that host nothing
	Hearsay bool `json:"hearsay,omitempty"`
}

var (
	secretName = regexp.MustCompile(`(?i)key|token|secret|passw|credential`)
	envRef     = regexp.MustCompile(`^\{env:(\w+)\}$`)
)

func value(v string) string {
	if m := envRef.FindStringSubmatch(v); m != nil {
		return os.Getenv(m[1])
	}
	return v
}

// Secrets are the keys in the server's own settings, to be masked.
func (s Server) Secrets() (out []string) {
	for k, v := range s.Env {
		if v = value(v); v != "" && secretName.MatchString(k) {
			out = append(out, v)
		}
	}
	return out
}

// environ is what the server's process gets: osm's environment without what is named like a key, since most servers are
// other people's packages, and then the entry's own env.
func environ(env map[string]string) []string {
	out := slices.DeleteFunc(os.Environ(), func(kv string) bool { k, _, _ := strings.Cut(kv, "="); return secretName.MatchString(k) })
	for k, v := range env {
		out = append(out, k+"="+value(v))
	}
	return out
}

// UnmarshalJSON also takes an entry as other agents write it: Claude Code's command string with args, OpenCode's
// environment.
func (s *Server) UnmarshalJSON(b []byte) error {
	var r struct {
		URL              string
		Command          json.RawMessage
		Args, Hide       []string
		About            string
		Off, Hearsay     bool
		Env, Environment map[string]string
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return err
	}
	*s = Server{URL: r.URL, Env: r.Env, Hide: r.Hide, About: r.About, Off: r.Off, Hearsay: r.Hearsay}
	if s.Env == nil {
		s.Env = r.Environment
	}
	if len(r.Command) > 0 && r.Command[0] == '"' {
		var c string
		if err := json.Unmarshal(r.Command, &c); err != nil {
			return err
		}
		s.Command = []string{c}
	} else if len(r.Command) > 0 {
		if err := json.Unmarshal(r.Command, &s.Command); err != nil {
			return err
		}
	}
	s.Command = append(s.Command, r.Args...)
	return nil
}

func (s Server) hides(tool string) bool {
	return slices.ContainsFunc(s.Hide, func(p string) bool { ok, _ := path.Match(p, tool); return ok })
}

type Tool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
	Annotations struct {
		ReadOnlyHint bool `json:"readOnlyHint"`
	} `json:"annotations"`
}

// transport sends one JSON-RPC message; for a request (id > 0) it returns the reply with that id.
type transport interface {
	send(ctx context.Context, msg []byte, id int64) (json.RawMessage, error)
	close() error
}

type Conn struct {
	Tools []Tool
	About string     // the server's own instructions
	mu    sync.Mutex // one call at a time
	id    int64
	t     transport
}

type rpcReply struct {
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// Connect starts or reaches the server, does the handshake and lists its tools.
func Connect(ctx context.Context, s Server) (*Conn, error) {
	var t transport
	var err error
	switch {
	case s.URL != "":
		t = &httpT{url: s.URL}
	case len(s.Command) > 0:
		t, err = startStdio(s.Command, s.Env)
	default:
		err = errors.New("no url or command")
	}
	if err != nil {
		return nil, err
	}
	c := &Conn{t: t}
	if err := c.handshake(ctx); err != nil {
		c.Close()
		return nil, err
	}
	c.Tools = slices.DeleteFunc(c.Tools, func(t Tool) bool { return s.hides(t.Name) })
	return c, nil
}

func (c *Conn) handshake(ctx context.Context) error {
	res, err := c.request(ctx, "initialize", map[string]any{"protocolVersion": protocol, "capabilities": map[string]any{},
		"clientInfo": map[string]any{"name": "osm", "version": "1"}})
	if err != nil {
		return fmt.Errorf("initialize: %w", err)
	}
	var r struct {
		ProtocolVersion string `json:"protocolVersion"`
		Instructions    string `json:"instructions"`
	}
	json.Unmarshal(res, &r)
	c.About = strings.TrimSpace(r.Instructions)
	if h, ok := c.t.(*httpT); ok {
		h.version = cmpOr(r.ProtocolVersion, protocol)
	}
	note, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})
	if _, err := c.t.send(ctx, note, 0); err != nil {
		return fmt.Errorf("initialized: %w", err)
	}
	cursor := ""
	for page := 0; page < 100; page++ {
		params := map[string]any{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		res, err := c.request(ctx, "tools/list", params)
		if err != nil {
			return fmt.Errorf("tools/list: %w", err)
		}
		var r struct {
			Tools      []Tool `json:"tools"`
			NextCursor string `json:"nextCursor"`
		}
		if err := json.Unmarshal(res, &r); err != nil {
			return fmt.Errorf("tools/list: %w", err)
		}
		c.Tools = append(c.Tools, r.Tools...)
		if cursor = r.NextCursor; cursor == "" {
			break
		}
	}
	return nil
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func (c *Conn) request(ctx context.Context, method string, params any) (json.RawMessage, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.id++
	msg, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": c.id, "method": method, "params": params})
	raw, err := c.t.send(ctx, msg, c.id)
	if err != nil {
		return nil, err
	}
	var r rpcReply
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, err
	}
	if r.Error != nil {
		return nil, fmt.Errorf("%s (%d)", r.Error.Message, r.Error.Code)
	}
	return r.Result, nil
}

// Call runs a tool: its text content joined, other content named ([image], [resource]).
func (c *Conn) Call(ctx context.Context, name string, args json.RawMessage) (string, error) {
	if len(bytes.TrimSpace(args)) == 0 {
		args = json.RawMessage(`{}`)
	}
	res, err := c.request(ctx, "tools/call", map[string]any{"name": name, "arguments": args})
	if err != nil {
		return "", err
	}
	var r struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	}
	if err := json.Unmarshal(res, &r); err != nil {
		return "", err
	}
	var parts []string
	for _, p := range r.Content {
		if p.Type == "text" {
			parts = append(parts, p.Text)
		} else {
			parts = append(parts, "["+p.Type+"]")
		}
	}
	out := strings.Join(parts, "\n")
	if r.IsError {
		out = "(tool error) " + out
	}
	return out, nil
}

func (c *Conn) Close() error { return c.t.close() }

// idOf: the message's id when it is a reply (no method).
func idOf(line []byte) (id json.RawMessage, method string, ok bool) {
	var m struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
	}
	if json.Unmarshal(line, &m) != nil {
		return nil, "", false
	}
	return m.ID, m.Method, true
}

// stdio: the server is a process outside the jail (Burp and IDA need the host), in its own process group.
type stdioT struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	lines  chan []byte   // stdout lines; closed at EOF
	exited chan struct{} // closed once the process has been waited for
	stderr tail
}

func startStdio(argv []string, env map[string]string) (*stdioT, error) {
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = environ(env)
	s := &stdioT{cmd: cmd, lines: make(chan []byte, 16), exited: make(chan struct{})}
	cmd.Stderr = &s.stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var err error
	if s.stdin, err = cmd.StdinPipe(); err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	go func() {
		sc := bufio.NewScanner(out)
		sc.Buffer(nil, 32<<20)
		for sc.Scan() {
			s.lines <- bytes.Clone(sc.Bytes())
		}
		close(s.lines)
		cmd.Wait() // after the last read, as StdoutPipe requires; it also waits for stderr
		close(s.exited)
	}()
	return s, nil
}

func (s *stdioT) send(ctx context.Context, msg []byte, id int64) (json.RawMessage, error) {
	if _, err := s.stdin.Write(append(msg, '\n')); err != nil {
		return nil, s.dead(err)
	}
	if id == 0 {
		return nil, nil
	}
	want := strconv.FormatInt(id, 10)
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err() // a late reply is dropped by id on a later call
		case line, ok := <-s.lines:
			if !ok {
				return nil, s.dead(nil)
			}
			rid, method, isRPC := idOf(line)
			switch {
			case !isRPC: // a log line on stdout
			case method != "" && rid != nil: // the server asks us something
				var r any = map[string]any{"jsonrpc": "2.0", "id": rid, "result": map[string]any{}}
				if method != "ping" {
					r = map[string]any{"jsonrpc": "2.0", "id": rid, "error": map[string]any{"code": -32601, "message": "not supported"}}
				}
				b, _ := json.Marshal(r)
				s.stdin.Write(append(b, '\n'))
			case method == "" && string(rid) == want:
				return line, nil
			}
		}
	}
}

// dead: the error for a server that went away, with the end of what it printed to stderr.
func (s *stdioT) dead(err error) error {
	select {
	case <-s.exited:
	case <-time.After(2 * time.Second):
	}
	msg := "the server exited"
	if err != nil {
		msg += " (" + err.Error() + ")"
	}
	if t := strings.TrimSpace(s.stderr.String()); t != "" {
		msg += ": " + t
	}
	return errors.New(msg)
}

func (s *stdioT) close() error {
	syscall.Kill(-s.cmd.Process.Pid, syscall.SIGKILL)
	s.stdin.Close()
	go func() {
		for range s.lines { // let the reader reach EOF so Wait runs
		}
	}()
	select {
	case <-s.exited:
	case <-time.After(3 * time.Second):
	}
	return nil
}

// tail keeps the last 2 KB written to it.
type tail struct {
	mu sync.Mutex
	b  []byte
}

func (t *tail) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.b = append(t.b, p...)
	if len(t.b) > 2048 {
		t.b = t.b[len(t.b)-2048:]
	}
	return len(p), nil
}

func (t *tail) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return strings.ToValidUTF8(string(t.b), "")
}

// httpT: streamable HTTP. The session id the server gives at initialize goes on every later request.
type httpT struct {
	url, session, version string
}

func (h *httpT) send(ctx context.Context, msg []byte, id int64) (json.RawMessage, error) {
	req, err := http.NewRequestWithContext(ctx, "POST", h.url, bytes.NewReader(msg))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if h.session != "" {
		req.Header.Set("Mcp-Session-Id", h.session)
	}
	if h.version != "" {
		req.Header.Set("MCP-Protocol-Version", h.version)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if s := resp.Header.Get("Mcp-Session-Id"); s != "" {
		h.session = s
	}
	body := io.LimitReader(resp.Body, 32<<20)
	if resp.StatusCode >= 400 {
		b, _ := io.ReadAll(io.LimitReader(body, 300))
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	if id == 0 {
		return nil, nil
	}
	want := strconv.FormatInt(id, 10)
	if !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		b, err := io.ReadAll(body)
		if err != nil {
			return nil, err
		}
		return b, nil
	}
	// an event stream: data lines, an event ends at a blank line; the reply is the event with our id
	sc := bufio.NewScanner(body)
	sc.Buffer(nil, 32<<20)
	var data []string
	for {
		more := sc.Scan()
		line := sc.Text()
		if d, ok := strings.CutPrefix(line, "data:"); ok && more {
			data = append(data, strings.TrimPrefix(d, " "))
			continue
		}
		if (line == "" || !more) && len(data) > 0 {
			ev := []byte(strings.Join(data, "\n"))
			data = nil
			if rid, method, ok := idOf(ev); ok && method == "" && string(rid) == want {
				return ev, nil
			}
		}
		if !more {
			if err := sc.Err(); err != nil {
				return nil, err
			}
			return nil, errors.New("the event stream ended without a reply")
		}
	}
}

func (h *httpT) close() error { return nil }
