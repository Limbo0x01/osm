// Package model is the client for any OpenAI-compatible chat endpoint: a local llama.cpp llama-server (started
// with --jinja, so the GGUF's own chat template renders the tools and parses tool calls), or a hosted API
// (OpenAI, OpenRouter, Claude's OpenAI-compatible endpoint, ...) when a key is set.
package model

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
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
	// ExtraContent is a provider extension that must be echoed back verbatim with the call.
	// Gemini 3's OpenAI-compatible endpoint puts its thought_signature here
	// (extra_content.google.thought_signature) and rejects the next request without it.
	ExtraContent json.RawMessage `json:"extra_content,omitempty"`
}

// Efforts, weakest to strongest. "off" is no reasoning; the rest scale the
// thinking budget. Local llama.cpp has no effort knob, so a level becomes a
// thinking_budget_tokens cap in chat_template_kwargs (plus reasoning_effort
// for servers that honor it); hosted APIs get reasoning_effort (OpenAI,
// OpenRouter, vLLM, DeepSeek). Servers that don't know a level ignore it.
var Efforts = []string{"off", "low", "medium", "high", "xhigh"}

// EffortBudget is the thinking-token cap for a level (0 = thinking off).
// Clamped to the reply's MaxTokens when the request goes out.
var EffortBudget = map[string]int{"off": 0, "low": 1024, "medium": 4096, "high": 16384, "xhigh": 32768}

// NormalizeEffort canonicalizes a level: "" and "on" mean high (the old
// default), case-insensitive. ok=false for anything else.
func NormalizeEffort(s string) (eff string, ok bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "on", "true", "1":
		return "high", true
	case "off", "false", "0", "none", "disabled":
		return "off", true
	}
	s = strings.ToLower(strings.TrimSpace(s))
	for _, e := range Efforts {
		if e == s {
			return e, true
		}
	}
	return "", false
}

type Params struct {
	Temperature, TopP float64
	TopK, MaxTokens   int
	Effort            string // off|low|medium|high|xhigh; "" = high
}

type Reply struct {
	Msg                     Msg
	PromptTokens, GenTokens int
	TPS                     float64 // generation speed, tokens/s: llama-server's own timing, else tokens / reply time
	Cut                     bool    // stopped at the token limit (finish_reason "length"): the reply is incomplete
}

type Client struct {
	URL   string // base URL incl. /v1, e.g. http://127.0.0.1:8090/v1 or https://api.anthropic.com/v1
	Key   string // API key (Bearer); "" = local server
	Model string // model name; local llama-server ignores it
	HTTP  *http.Client
	// Stream, when set, gets the reply while it is generated (think: reasoning text, else answer text) and the
	// request asks for server-sent events; Chat still returns the whole reply.
	Stream func(think bool, text string)
	Busy   func(why string) // a busy server is asked again later: tells the user why nothing moves; nil = silent
	Mask   []string         // secrets (the configured API keys) masked out of what a hosted API is sent
	Next   *Client          // the model that takes over when this one fails for good; nil = none
	Fell   func(why string) // told when Next takes over
	Name   string           // what the user calls it ("provider/model"); "" = Model, else URL
}

func (c *Client) name() string { return cmp.Or(c.Name, c.Model, c.URL) }

// skipped: it failed for good a short while ago, so Next is asked instead.
func (c *Client) skipped() bool {
	until, ok := down.Load(c.URL + " " + c.Model)
	return c.Next != nil && ok && time.Now().Before(until.(time.Time))
}

// Now names the model that is asked right now: this one, or the first after it that didn't just fail.
func (c *Client) Now() string {
	for c.skipped() {
		c = c.Next
	}
	return c.name()
}

type usage struct {
	Prompt     int `json:"prompt_tokens"`
	Completion int `json:"completion_tokens"`
}

type timings struct {
	Gen float64 `json:"predicted_per_second"` // llama-server's own measure
}

// secretRE: key-shaped text (private-key blocks, cut ones too; OpenAI/Anthropic, GitHub, AWS, Slack, Google keys).
var secretRE = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----(?:[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----|[\s\S]*)` +
	`|\bsk-[A-Za-z0-9_-]{20,}|\bgh[pousr]_[A-Za-z0-9]{30,}|\bgithub_pat_[A-Za-z0-9_]{30,}|\bAKIA[0-9A-Z]{16}\b` +
	`|\bxox[abposr]-[A-Za-z0-9-]{10,}|\bAIza[0-9A-Za-z_-]{35}`)

// mask hides keys in text bound for a hosted API: the shapes above, its own key and the values in c.Mask.
// shortcut: "hosted" means "has a key"; a remote server without one gets the text as is.
func (c *Client) mask(s string) string { return Mask(s, append(c.Mask, c.Key)) }

// Mask hides key-shaped text and the given secrets.
func Mask(s string, secrets []string) string {
	for _, k := range secrets {
		if len(k) >= 8 {
			s = strings.ReplaceAll(s, k, "[masked]")
		}
	}
	return secretRE.ReplaceAllString(s, "[masked]")
}

// Chat sends one non-streaming completion request. tools is a JSON array of tool schemas (may be nil).
// With a key (hosted API) only portable fields go out: OpenAI rejects llama.cpp's extras (top_k, min_p, ...) and
// Claude 4.7+ rejects temperature < 1 and top_p, so the provider's own sampling defaults apply.
// A busy or rate-limited server (429, 502, 503, 529), or one that answered before and is now down, is asked again,
// busyTries times, after the time it names or 2, 4, 8, 16, then 30 s: a big model can take minutes to load again.
var busyTries, busyWait = 8, 2 * time.Second

// down: the models (URL, space, name) that failed for good, and until when Next is asked at once instead: a used-up
// quota or a dead server is not waited for again with every step.
var down sync.Map

var downFor = 5 * time.Minute

// answered: the server URLs that gave a whole reply in this process. A first request that can't connect is a wrong
// address or a server nobody started: that is said at once.
var answered sync.Map

var errCut = errors.New("the stream ended before the reply finished")

// errGarbled: llama-server could not parse what the model wrote (a tool call gone wrong) and says HTTP 500. The next
// reply is another one, so it is asked again at once.
var errGarbled = errors.New("the model's reply was garbled")

func garbled(b []byte) bool {
	return bytes.Contains(b, []byte("output that does not match the expected"))
}

// own: the server refused the request for what is in it (too long, a shape it doesn't take). Another model is not
// asked for that: the fault would only move to a weaker one.
type own struct{ error }

func (o own) Unwrap() error { return o.error }

// again: err may pass with time. after: the wait the server named, -1 = none.
type again struct {
	err   error
	after time.Duration
}

func (a again) Error() string { return a.err.Error() }
func (a again) Unwrap() error { return a.err }

// dropped marks a connection that failed as worth another try, if the server is known to work.
func (c *Client) dropped(ctx context.Context, err error) error {
	var ne net.Error
	if _, ok := answered.Load(c.URL); !ok || ctx.Err() != nil || errors.As(err, &ne) && ne.Timeout() {
		return err
	}
	return again{err, -1}
}

// googleEndpoint: a Google-hosted OpenAI-compatible endpoint (Gemini API or Vertex AI).
// Only those get a tool call's extra_content back: it carries Gemini's thought_signature,
// and strict providers reject fields they don't know.
func (c *Client) googleEndpoint() bool {
	u, err := url.Parse(c.URL)
	return err == nil && (u.Hostname() == "googleapis.com" || strings.HasSuffix(u.Hostname(), ".googleapis.com"))
}

// Chat asks the model, and the next one in line (Next) when this one fails for good.
func (c *Client) Chat(ctx context.Context, msgs []Msg, tools json.RawMessage, p Params) (Reply, error) {
	if c.Next == nil {
		return c.chat(ctx, msgs, tools, p)
	}
	if c.skipped() {
		return c.Next.Chat(ctx, msgs, tools, p)
	}
	rep, err := c.chat(ctx, msgs, tools, p)
	var o own
	if err == nil || ctx.Err() != nil || errors.As(err, &o) || errors.Is(err, errGarbled) { // or stopped by the user
		return rep, err
	}
	down.Store(c.URL+" "+c.Model, time.Now().Add(downFor))
	if c.Fell != nil {
		c.Fell(fmt.Sprintf("%s failed (%s): going on with %s, and asking it again in %s", c.name(),
			strings.Join(strings.Fields(c.mask(err.Error())), " "), c.Next.Now(), downFor))
	}
	if rep, err2 := c.Next.Chat(ctx, msgs, tools, p); err2 == nil {
		return rep, nil
	} else {
		return rep, fmt.Errorf("%w; before it %s: %v", err2, c.name(), err)
	}
}

func (c *Client) chat(ctx context.Context, msgs []Msg, tools json.RawMessage, p Params) (Reply, error) {
	msgs = slices.Clone(msgs) // a copy: the caller keeps its history as it was
	for i := range msgs {
		msgs[i].ToolCalls = slices.Clone(msgs[i].ToolCalls)
		if c.Key != "" { // hosted APIs reject or bill thinking sent back (DeepSeek-style)
			msgs[i].Reasoning, msgs[i].Content = "", c.mask(msgs[i].Content)
		}
		for j := range msgs[i].ToolCalls {
			if !c.googleEndpoint() {
				msgs[i].ToolCalls[j].ExtraContent = nil
			}
			if c.Key == "" {
				continue
			}
			f := &msgs[i].ToolCalls[j].Function
			if m := c.mask(f.Arguments); m != f.Arguments {
				if f.Arguments = m; !json.Valid([]byte(m)) { // a cut private key takes the closing quote with it
					f.Arguments = `{"masked":true}`
				}
			}
		}
	}
	req := map[string]any{"messages": msgs}
	if c.Model != "" {
		req["model"] = c.Model
	}
	effort, _ := NormalizeEffort(p.Effort)
	if effort == "" {
		effort = "high"
	}
	if c.Key != "" {
		req["max_completion_tokens"] = p.MaxTokens
		if effort != "off" {
			req["reasoning_effort"] = effort // OpenAI / OpenRouter / vLLM / DeepSeek
		}
	} else { // llama.cpp: the sampling the model was tuned with
		ctk := map[string]any{"enable_thinking": effort != "off"}
		if effort != "off" { // the template caps the think block; 0 = uncapped
			budget := EffortBudget[effort]
			if p.MaxTokens > 0 && budget > p.MaxTokens {
				budget = p.MaxTokens
			}
			ctk["thinking_budget_tokens"] = budget
			req["reasoning_effort"] = effort // vLLM/Ollama-compat servers; llama.cpp ignores it
		}
		for k, v := range map[string]any{"max_tokens": p.MaxTokens, "temperature": p.Temperature, "top_p": p.TopP,
			"top_k": p.TopK, "min_p": 0, "cache_prompt": true, "chat_template_kwargs": ctk} {
			req[k] = v
		}
	}
	if len(tools) > 0 {
		req["tools"] = tools
	}
	if c.Stream != nil {
		req["stream"], req["stream_options"] = true, map[string]bool{"include_usage": true}
	}
	body, err := json.Marshal(req)
	if err != nil {
		return Reply{}, err
	}
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	cuts := 0
	for try := 0; ; try++ {
		rep, err := c.send(ctx, hc, body)
		var a again
		if err == nil {
			answered.Store(c.URL, true)
			return rep, nil
		}
		if errors.Is(err, errCut) || errors.Is(err, errGarbled) { // every try costs the whole reply again
			cuts++
		}
		if !errors.As(err, &a) || try == busyTries || cuts > 2 {
			return Reply{}, err
		}
		wait := min(busyWait<<try, 15*busyWait)
		if a.after >= 0 {
			wait = a.after
		}
		if wait > time.Minute { // a used-up daily quota, not a busy moment: say so now
			return Reply{}, err
		}
		if c.Busy != nil {
			c.Busy(fmt.Sprintf("asking again in %s: %s", wait, strings.Join(strings.Fields(err.Error()), " ")))
		}
		select {
		case <-time.After(wait + time.Duration(rand.Int63n(int64(wait)/4+1))): // helpers must not all come back at once
		case <-ctx.Done():
			return Reply{}, fmt.Errorf("model server: %w", ctx.Err())
		}
	}
}

// send asks once.
func (c *Client) send(ctx context.Context, hc *http.Client, body []byte) (Reply, error) {
	hr, err := http.NewRequestWithContext(ctx, "POST", strings.TrimSuffix(c.URL, "/")+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return Reply{}, err
	}
	hr.Header.Set("Content-Type", "application/json")
	if c.Key != "" {
		hr.Header.Set("Authorization", "Bearer "+c.Key)
	}
	start := time.Now()
	resp, err := hc.Do(hr)
	if err != nil {
		return Reply{}, c.dropped(ctx, fmt.Errorf("model server: %w", err))
	}
	defer resp.Body.Close()
	var rep Reply
	if resp.StatusCode == 200 && c.Stream != nil && strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		if rep, err = c.readStream(resp.Body); err != nil {
			if errors.Is(err, errCut) {
				err = c.dropped(ctx, err)
			}
			return Reply{}, err
		}
	} else { // also a server that ignored "stream"
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			return Reply{}, c.dropped(ctx, fmt.Errorf("model server: %w: %w", errCut, err))
		}
		if resp.StatusCode != 200 {
			if garbled(raw) {
				return Reply{}, again{fmt.Errorf("model server: %w: HTTP %d: %.300s", errGarbled, resp.StatusCode, raw), 0}
			}
			err := fmt.Errorf("model server: HTTP %d: %.300s", resp.StatusCode, raw)
			if slices.Contains([]int{429, 502, 503, 529}, resp.StatusCode) {
				after := time.Duration(-1)
				if n, e := strconv.Atoi(resp.Header.Get("Retry-After")); e == nil && n >= 0 {
					after = time.Duration(n) * time.Second
				}
				return Reply{}, again{err, after}
			}
			if slices.Contains([]int{400, 413, 422}, resp.StatusCode) {
				return Reply{}, own{err}
			}
			return Reply{}, err
		}
		var out struct {
			Choices []struct {
				Message Msg
				Finish  string `json:"finish_reason"`
			} `json:"choices"`
			Usage   usage   `json:"usage"`
			Timings timings `json:"timings"`
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			return Reply{}, fmt.Errorf("model server: bad JSON: %w", err)
		}
		if len(out.Choices) == 0 {
			return Reply{}, fmt.Errorf("model server: no choices: %.300s", raw)
		}
		rep = Reply{Msg: out.Choices[0].Message, PromptTokens: out.Usage.Prompt, GenTokens: out.Usage.Completion, TPS: out.Timings.Gen,
			Cut: out.Choices[0].Finish == "length"}
	}
	if rep.TPS == 0 && rep.GenTokens > 0 { // includes network and prompt time, so a lower bound
		rep.TPS = float64(rep.GenTokens) / time.Since(start).Seconds()
	}
	return rep, nil
}

// readStream joins a streamed reply (server-sent events in OpenAI's chunk format), passing text on as it comes.
func (c *Client) readStream(r io.Reader) (Reply, error) {
	rep := Reply{Msg: Msg{Role: "assistant"}}
	var content, reasoning strings.Builder
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 16<<20)
	got, done := false, false // done: [DONE] or a finish_reason came; without either the connection dropped mid-reply
	for sc.Scan() {
		data, ok := strings.CutPrefix(sc.Text(), "data:")
		if data = strings.TrimSpace(data); !ok || data == "" {
			continue
		}
		if data == "[DONE]" {
			done = true
			break
		}
		var ch struct {
			Choices []struct {
				Delta struct {
					Content   string `json:"content"`
					Reasoning string `json:"reasoning_content"`
					ToolCalls []struct {
						Index        int    `json:"index"`
						ID           string `json:"id"`
						Type         string `json:"type"`
						Function     struct{ Name, Arguments string }
						ExtraContent json.RawMessage `json:"extra_content"`
					} `json:"tool_calls"`
				} `json:"delta"`
				Finish string `json:"finish_reason"`
			} `json:"choices"`
			Usage   *usage          `json:"usage"`
			Timings *timings        `json:"timings"`
			Error   json.RawMessage `json:"error"`
		}
		if err := json.Unmarshal([]byte(data), &ch); err != nil {
			return rep, fmt.Errorf("model server: bad stream chunk: %.300s", data)
		}
		if len(ch.Error) > 0 && string(ch.Error) != "null" {
			if garbled(ch.Error) {
				return rep, again{fmt.Errorf("model server: %w: %.300s", errGarbled, ch.Error), 0}
			}
			return rep, fmt.Errorf("model server: %.300s", ch.Error)
		}
		got = true
		if ch.Usage != nil {
			rep.PromptTokens, rep.GenTokens = ch.Usage.Prompt, ch.Usage.Completion
		}
		if ch.Timings != nil {
			rep.TPS = ch.Timings.Gen
		}
		for _, choice := range ch.Choices {
			rep.Cut = rep.Cut || choice.Finish == "length"
			done = done || choice.Finish != ""
			d := choice.Delta
			if d.Reasoning != "" {
				reasoning.WriteString(d.Reasoning)
				c.Stream(true, d.Reasoning)
			}
			if d.Content != "" {
				content.WriteString(d.Content)
				c.Stream(false, d.Content)
			}
			for _, tc := range d.ToolCalls {
				if tc.Index < 0 || tc.Index > 64 {
					return rep, fmt.Errorf("model server: tool call index %d", tc.Index)
				}
				for len(rep.Msg.ToolCalls) <= tc.Index {
					rep.Msg.ToolCalls = append(rep.Msg.ToolCalls, ToolCall{Type: "function"})
				}
				call := &rep.Msg.ToolCalls[tc.Index]
				if tc.ID != "" {
					call.ID = tc.ID
				}
				call.Function.Name += tc.Function.Name
				call.Function.Arguments += tc.Function.Arguments
				if len(tc.ExtraContent) > 0 { // Gemini's thought_signature, echoed back with the call
					call.ExtraContent = tc.ExtraContent
				}
			}
		}
	}
	if err := sc.Err(); err != nil {
		return rep, fmt.Errorf("model server: %w: %w", errCut, err)
	}
	if !got {
		return rep, fmt.Errorf("model server: empty stream")
	}
	if !done {
		return rep, fmt.Errorf("model server: %w", errCut)
	}
	rep.Msg.Content, rep.Msg.Reasoning = content.String(), reasoning.String()
	return rep, nil
}
