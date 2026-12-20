// fakemcp is a stdio MCP server for tests: a log line first, tools over two pages, a ping to the client.
// Tools: echo (read-only, returns its arguments), slow (10 s), pic (an image); FAKEMCP_EXTRA=a,b adds more.
// FAKEMCP_LOG names a file that gets every method it receives (and "reply:ID" for answers to its own requests).
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

var mu sync.Mutex

func send(v any) {
	b, _ := json.Marshal(v)
	mu.Lock()
	fmt.Printf("%s\n", b)
	mu.Unlock()
}

func reply(id json.RawMessage, result any) {
	send(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
}

func logLine(s string) {
	if p := os.Getenv("FAKEMCP_LOG"); p != "" {
		f, _ := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		fmt.Fprintln(f, s)
		f.Close()
	}
}

func tool(name string, ro bool) map[string]any {
	return map[string]any{"name": name, "description": "the " + name + " tool",
		"inputSchema": map[string]any{"type": "object"}, "annotations": map[string]any{"readOnlyHint": ro}}
}

func main() {
	fmt.Println("starting up…") // not JSON-RPC: the client must skip it
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		var m struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Cursor    string          `json:"cursor"`
				Name      string          `json:"name"`
				Arguments json.RawMessage `json:"arguments"`
			} `json:"params"`
		}
		if json.Unmarshal(sc.Bytes(), &m) != nil {
			continue
		}
		if m.Method == "" {
			logLine("reply:" + strings.Trim(string(m.ID), `"`))
			continue
		}
		logLine(m.Method)
		switch m.Method {
		case "initialize":
			reply(m.ID, map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{"tools": map[string]any{}},
				"serverInfo": map[string]any{"name": "fakemcp", "version": "1"}})
		case "tools/list":
			if m.Params.Cursor == "" {
				send(map[string]any{"jsonrpc": "2.0", "id": "srv1", "method": "ping"})
				reply(m.ID, map[string]any{"tools": []any{tool("echo", true), tool("slow", false)}, "nextCursor": "p2"})
				break
			}
			tools := []any{tool("pic", false)}
			for _, n := range strings.Split(os.Getenv("FAKEMCP_EXTRA"), ",") {
				if n != "" {
					tools = append(tools, tool(n, false))
				}
			}
			reply(m.ID, map[string]any{"tools": tools})
		case "tools/call":
			go func(id json.RawMessage, name string, args json.RawMessage) {
				switch name {
				case "slow":
					time.Sleep(10 * time.Second)
					reply(id, map[string]any{"content": []any{map[string]any{"type": "text", "text": "slow done"}}})
				case "pic":
					reply(id, map[string]any{"content": []any{map[string]any{"type": "image", "data": "iVBORw0K", "mimeType": "image/png"}}})
				default:
					reply(id, map[string]any{"content": []any{map[string]any{"type": "text", "text": string(args)}}})
				}
			}(m.ID, m.Params.Name, m.Params.Arguments)
		default:
			if m.ID != nil {
				send(map[string]any{"jsonrpc": "2.0", "id": m.ID, "error": map[string]any{"code": -32601, "message": "no " + m.Method}})
			}
		}
	}
}
