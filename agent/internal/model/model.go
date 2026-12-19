// Package model is the client for any OpenAI-compatible chat endpoint: a local llama.cpp llama-server (started
// with --jinja, so the GGUF's own chat template renders the tools and parses tool calls), or a hosted API
// (OpenAI, OpenRouter, Claude's OpenAI-compatible endpoint, ...) when a key is set.
package model

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

type Msg struct {
	Role       string     `json:"role"`
	Content    string     `json:"content"`
	Reasoning  string     `json:"reasoning_content,omitempty"`
	ToolCalls  []ToolCall `json:"tool_calls,omitempty"`
	ToolCallID string     `json:"tool_call_id,omitempty"`
}

type ToolCall struct {
	ID       string `json:"id,omitempty"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"` // a JSON object as a string (OpenAI format)
	} `json:"function"`
}

type Params struct {
	Temperature, TopP float64
	TopK, MaxTokens   int
	Think             bool // Qwen3 enable_thinking
}

type Reply struct {
	Msg                     Msg
	PromptTokens, GenTokens int
	TPS                     float64 // generation speed, tokens/s: llama-server's own timing, else tokens / reply time
}

type Client struct {
	URL   string // base URL incl. /v1, e.g. http://127.0.0.1:8090/v1 or https://api.anthropic.com/v1
	Key   string // API key (Bearer); "" = local server
	Model string // model name; local llama-server ignores it
	HTTP  *http.Client
}

// Chat sends one non-streaming completion request. tools is a JSON array of tool schemas (may be nil).
// With a key (hosted API) only portable fields go out: OpenAI rejects llama.cpp's extras (top_k, min_p, ...) and
// Claude 4.7+ rejects temperature < 1 and top_p, so the provider's own sampling defaults apply.
func (c *Client) Chat(ctx context.Context, msgs []Msg, tools json.RawMessage, p Params) (Reply, error) {
	req := map[string]any{"messages": msgs}
	if c.Model != "" {
		req["model"] = c.Model
	}
	if c.Key != "" {
		req["max_completion_tokens"] = p.MaxTokens
	} else { // llama.cpp: the sampling the model was tuned with
		for k, v := range map[string]any{"max_tokens": p.MaxTokens, "temperature": p.Temperature, "top_p": p.TopP,
			"top_k": p.TopK, "min_p": 0, "cache_prompt": true,
			"chat_template_kwargs": map[string]bool{"enable_thinking": p.Think}} {
			req[k] = v
		}
	}
	if len(tools) > 0 {
		req["tools"] = tools
	}
	body, err := json.Marshal(req)
	if err != nil {
		return Reply{}, err
	}
	hr, err := http.NewRequestWithContext(ctx, "POST", strings.TrimSuffix(c.URL, "/")+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return Reply{}, err
	}
	hr.Header.Set("Content-Type", "application/json")
	if c.Key != "" {
		hr.Header.Set("Authorization", "Bearer "+c.Key)
	}
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	start := time.Now()
	resp, err := hc.Do(hr)
	if err != nil {
		return Reply{}, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return Reply{}, err
	}
	if resp.StatusCode != 200 {
		return Reply{}, fmt.Errorf("model server: HTTP %d: %.300s", resp.StatusCode, raw)
	}
	var out struct {
		Choices []struct{ Message Msg } `json:"choices"`
		Usage   struct {
			Prompt     int `json:"prompt_tokens"`
			Completion int `json:"completion_tokens"`
		} `json:"usage"`
		Timings struct {
			Gen float64 `json:"predicted_per_second"`
		} `json:"timings"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return Reply{}, fmt.Errorf("model server: bad JSON: %w", err)
	}
	if len(out.Choices) == 0 {
		return Reply{}, fmt.Errorf("model server: no choices: %.300s", raw)
	}
	rep := Reply{Msg: out.Choices[0].Message, PromptTokens: out.Usage.Prompt, GenTokens: out.Usage.Completion, TPS: out.Timings.Gen}
	if rep.TPS == 0 && rep.GenTokens > 0 { // includes network and prompt time, so a lower bound
		rep.TPS = float64(rep.GenTokens) / time.Since(start).Seconds()
	}
	return rep, nil
}
