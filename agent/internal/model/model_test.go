package model

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

const toolReply = `{"choices":[{"message":{"role":"assistant","content":"","reasoning_content":"look at files",
	"tool_calls":[{"id":"c1","type":"function","function":{"name":"run_shell","arguments":"{\"command\":\"ls\"}"}}]}}],
	"usage":{"prompt_tokens":120,"completion_tokens":30}}`

var tools = json.RawMessage(`[{"type":"function","function":{"name":"run_shell"}}]`)
var params = Params{Temperature: 0.6, TopP: 0.95, TopK: 20, MaxTokens: 2048, Effort: "high"}

func TestNormalizeEffort(t *testing.T) {
	for _, tc := range []struct {
		in, want string
		ok       bool
	}{
		{"", "high", true}, {"on", "high", true}, {"ON", "high", true}, {"1", "high", true},
		{"off", "off", true}, {"False", "off", true}, {"none", "off", true},
		{"low", "low", true}, {"MEDIUM", "medium", true}, {"high", "high", true}, {"xhigh", "xhigh", true},
		{"ultra", "", false}, {"2", "", false},
	} {
		eff, ok := NormalizeEffort(tc.in)
		if eff != tc.want || ok != tc.ok {
			t.Errorf("NormalizeEffort(%q) = %q,%v; want %q,%v", tc.in, eff, ok, tc.want, tc.ok)
		}
	}
}

func TestLocalServerGetsTunedSampling(t *testing.T) {
	var got map[string]any
	var auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			t.Errorf("path %s", r.URL.Path)
		}
		auth = r.Header.Get("Authorization")
		json.NewDecoder(r.Body).Decode(&got)
		w.Write([]byte(toolReply))
	}))
	defer srv.Close()

	rep, err := (&Client{URL: srv.URL + "/v1"}).Chat(context.Background(), []Msg{{Role: "user", Content: "hi"}}, tools, params)
	if err != nil {
		t.Fatal(err)
	}
	if auth != "" {
		t.Errorf("no key set, but sent Authorization %q", auth)
	}
	if got["max_tokens"].(float64) != 2048 || got["top_k"].(float64) != 20 || got["min_p"].(float64) != 0 || got["temperature"].(float64) != 0.6 {
		t.Errorf("sampling params not sent: %v", got)
	}
	ctk := got["chat_template_kwargs"].(map[string]any)
	if ctk["enable_thinking"] != true {
		t.Errorf("enable_thinking not sent: %v", ctk)
	}
	if ctk["thinking_budget_tokens"].(float64) != 2048 { // high is 16384, clamped to the reply limit
		t.Errorf("thinking budget not clamped to MaxTokens: %v", ctk)
	}
	if got["reasoning_effort"] != "high" {
		t.Errorf("reasoning_effort not sent: %v", got)
	}
	if len(got["tools"].([]any)) != 1 || got["messages"].([]any)[0].(map[string]any)["content"] != "hi" {
		t.Errorf("tools/messages not sent: %v", got)
	}
	m := rep.Msg
	if m.Reasoning != "look at files" || len(m.ToolCalls) != 1 || m.ToolCalls[0].Function.Name != "run_shell" ||
		m.ToolCalls[0].Function.Arguments != `{"command":"ls"}` || rep.PromptTokens != 120 || rep.GenTokens != 30 {
		t.Errorf("reply not decoded: %+v", rep)
	}
}

// fakeAPI behaves like the hosted providers: a key is required, a model name is required, OpenAI rejects
// fields it doesn't know, and Claude (4.7+) rejects temperature/top_p.
func fakeAPI(t *testing.T) *httptest.Server {
	known := map[string]bool{"model": true, "messages": true, "tools": true, "max_completion_tokens": true, "reasoning_effort": true}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sk-test" {
			http.Error(w, `{"error":"invalid api key"}`, 401)
			return
		}
		var req map[string]any
		json.NewDecoder(r.Body).Decode(&req)
		for k := range req {
			if !known[k] {
				http.Error(w, `{"error":"Unrecognized request argument supplied: `+k+`"}`, 400)
				return
			}
		}
		if req["model"] != "some-api-model" {
			http.Error(w, `{"error":"model required"}`, 400)
			return
		}
		w.Write([]byte(toolReply))
	}))
}

func TestHostedAPIGetsOnlyPortableFields(t *testing.T) {
	srv := fakeAPI(t)
	defer srv.Close()
	c := &Client{URL: srv.URL + "/v1", Key: "sk-test", Model: "some-api-model"}
	rep, err := c.Chat(context.Background(), []Msg{{Role: "user", Content: "hi"}}, tools, params)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Msg.ToolCalls) != 1 {
		t.Fatalf("reply not decoded: %+v", rep)
	}
	if _, err := (&Client{URL: srv.URL + "/v1", Model: "some-api-model"}).Chat(context.Background(),
		[]Msg{{Role: "user", Content: "hi"}}, tools, params); err == nil {
		t.Fatal("want an error without the key (HTTP 401)")
	}
}

func TestChatHTTPErrorIsAnError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":"context exceeded"}`, 400)
	}))
	defer srv.Close()
	_, err := (&Client{URL: srv.URL}).Chat(context.Background(), []Msg{{Role: "user", Content: "x"}}, nil, Params{})
	if err == nil {
		t.Fatal("want error on HTTP 400")
	}
}

// Live smoke test: OSM_ENDPOINT=http://127.0.0.1:PORT/v1 [OSM_MODEL_NAME=... OSM_API_KEY=...] go test ./internal/model -run Live
func TestLiveOneCompletion(t *testing.T) {
	url := os.Getenv("OSM_ENDPOINT")
	if url == "" {
		t.Skip("set OSM_ENDPOINT (llama-server --jinja, or an OpenAI-compatible API with OSM_API_KEY + OSM_MODEL_NAME)")
	}
	c := &Client{URL: url, Key: os.Getenv("OSM_API_KEY"), Model: os.Getenv("OSM_MODEL_NAME")}
	rep, err := c.Chat(context.Background(), []Msg{{Role: "user", Content: "Reply with the word OK."}},
		nil, Params{Temperature: 0.7, TopP: 0.8, TopK: 20, MaxTokens: 256})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Msg.Content == "" || rep.GenTokens == 0 {
		t.Fatalf("empty completion: %+v", rep)
	}
	t.Logf("reply: %q (%d prompt, %d gen tokens)", rep.Msg.Content, rep.PromptTokens, rep.GenTokens)
}

func TestSpeedFromTimingsOrClock(t *testing.T) {
	withTimings := strings.Replace(toolReply, `"usage"`, `"timings":{"predicted_per_second":54.3},"usage"`, 1)
	for _, c := range []struct {
		body string
		want func(float64) bool
	}{
		{withTimings, func(v float64) bool { return v == 54.3 }}, // llama-server measures it
		{toolReply, func(v float64) bool { return v > 0 }},       // hosted APIs: generated tokens / reply time
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(c.body)) }))
		rep, err := (&Client{URL: srv.URL}).Chat(context.Background(), []Msg{{Role: "user", Content: "x"}}, nil, Params{})
		srv.Close()
		if err != nil || !c.want(rep.TPS) {
			t.Fatalf("tps %v err %v", rep.TPS, err)
		}
	}
}

func TestStreamJoinsTheReply(t *testing.T) {
	var sent map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewDecoder(r.Body).Decode(&sent)
		w.Header().Set("Content-Type", "text/event-stream")
		for _, c := range []string{
			`{"choices":[{"delta":{"role":"assistant","reasoning_content":"hm"}}]}`,
			`{"choices":[{"delta":{"content":"Hel"}}]}`,
			`{"choices":[{"delta":{"content":"lo"}}]}`,
			`{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"c1","type":"function","function":{"name":"run_shell","arguments":"{\"comm"}}]}}]}`,
			`{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"and\":\"ls\"}"}}]}}]}`,
			`{"choices":[],"usage":{"prompt_tokens":7,"completion_tokens":5},"timings":{"predicted_per_second":99}}`,
		} {
			fmt.Fprintf(w, "data: %s\n\n", c)
		}
		fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer srv.Close()
	var got []string
	c := &Client{URL: srv.URL, Stream: func(think bool, s string) { got = append(got, fmt.Sprint(think, ":", s)) }}
	rep, err := c.Chat(context.Background(), []Msg{{Role: "user", Content: "x"}}, nil, Params{})
	if err != nil {
		t.Fatal(err)
	}
	if sent["stream"] != true {
		t.Fatalf("request did not ask to stream: %v", sent)
	}
	if strings.Join(got, "|") != "true:hm|false:Hel|false:lo" {
		t.Fatalf("deltas %q", got)
	}
	m := rep.Msg
	if m.Role != "assistant" || m.Content != "Hello" || m.Reasoning != "hm" || len(m.ToolCalls) != 1 ||
		m.ToolCalls[0].ID != "c1" || m.ToolCalls[0].Function.Name != "run_shell" || m.ToolCalls[0].Function.Arguments != `{"command":"ls"}` {
		t.Fatalf("joined %+v", m)
	}
	if rep.PromptTokens != 7 || rep.GenTokens != 5 || rep.TPS != 99 {
		t.Fatalf("usage %+v", rep)
	}
}

func TestStreamErrorChunkAndPlainJSONFallback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: {\"error\":{\"message\":\"context size exceeded\"}}\n\n")
	}))
	defer srv.Close()
	c := &Client{URL: srv.URL, Stream: func(bool, string) {}}
	if _, err := c.Chat(context.Background(), []Msg{{Role: "user", Content: "x"}}, nil, Params{}); err == nil || !strings.Contains(err.Error(), "context size exceeded") {
		t.Fatalf("error chunk: %v", err)
	}
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(toolReply)) }))
	defer plain.Close()
	c.URL = plain.URL // a server that ignores "stream" answers with one JSON body
	if rep, err := c.Chat(context.Background(), []Msg{{Role: "user", Content: "x"}}, nil, Params{}); err != nil || len(rep.Msg.ToolCalls) == 0 {
		t.Fatalf("plain JSON reply to a stream request: %+v %v", rep, err)
	}
}

func TestHostedAPIGetsNoReasoningBack(t *testing.T) {
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		w.Write([]byte(toolReply))
	}))
	defer srv.Close()
	hist := []Msg{{Role: "user", Content: "q"}, {Role: "assistant", Content: "a", Reasoning: "local thoughts"}, {Role: "user", Content: "q2"}}
	(&Client{URL: srv.URL, Key: "k"}).Chat(context.Background(), hist, nil, Params{})
	if strings.Contains(body, "reasoning_content") {
		t.Fatalf("hosted request carries reasoning: %s", body)
	}
	if hist[1].Reasoning == "" {
		t.Fatal("the caller's history was modified")
	}
	(&Client{URL: srv.URL}).Chat(context.Background(), hist, nil, Params{})
	if !strings.Contains(body, "local thoughts") {
		t.Fatal("a local server should keep the reasoning (its template may use it)")
	}
}

func TestFinishReasonLengthMeansCut(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"half an ans"},"finish_reason":"length"}]}`))
	}))
	defer plain.Close()
	if rep, err := (&Client{URL: plain.URL}).Chat(context.Background(), []Msg{{Role: "user", Content: "x"}}, nil, Params{}); err != nil || !rep.Cut {
		t.Fatalf("plain: %+v %v", rep, err)
	}
	sse := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"content\":\"half\"}}]}\n\ndata: {\"choices\":[{\"delta\":{},\"finish_reason\":\"length\"}]}\n\ndata: [DONE]\n\n")
	}))
	defer sse.Close()
	if rep, err := (&Client{URL: sse.URL, Stream: func(bool, string) {}}).Chat(context.Background(), []Msg{{Role: "user", Content: "x"}}, nil, Params{}); err != nil || !rep.Cut {
		t.Fatalf("stream: %+v %v", rep, err)
	}
}

func TestHostedRequestMasksSecrets(t *testing.T) {
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"ok"}}]}`))
	}))
	defer srv.Close()
	out := "AKIAABCDEFGHIJKLMNOP sk-ant-abcdefghijklmnopqrstuvwxyz0123 ghp_abcdefghijklmnopqrstuvwxyz0123456789 my-own-key-123 " +
		"-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaA\n-----END OPENSSH PRIVATE KEY----- flag{keep_this_one}"
	msgs := []Msg{{Role: "user", Content: "q"}, {Role: "tool", Content: out}}
	for _, key := range []string{"my-own-key-123", ""} {
		body = ""
		if _, err := (&Client{URL: srv.URL, Key: key, Mask: []string{"my-own-key-123"}}).Chat(context.Background(), msgs, nil, Params{}); err != nil {
			t.Fatal(err)
		}
		masked := strings.Count(body, "[masked]")
		if key != "" && (masked != 5 || !strings.Contains(body, "flag{keep_this_one}") || strings.Contains(body, "b3BlbnNzaA")) {
			t.Fatalf("hosted request not masked right (%d masks): %s", masked, body)
		}
		if key == "" && masked != 0 {
			t.Fatalf("a local server got masked text: %s", body)
		}
	}
	if msgs[1].Content != out {
		t.Fatal("the caller's messages were changed")
	}
}

func TestStreamCutOffIsAnError(t *testing.T) {
	for end, wantErr := range map[string]bool{
		"": true, // the connection dropped mid-reply
		`data: {"choices":[{"delta":{},"finish_reason":"stop"}]}` + "\n\n": false, // a finish without [DONE]
		"data: [DONE]\n\n": false,
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"content\":\"def f():\"}}]}\n\n"+end)
		}))
		_, err := (&Client{URL: srv.URL, Stream: func(bool, string) {}}).Chat(context.Background(), []Msg{{Role: "user", Content: "x"}}, nil, Params{})
		srv.Close()
		if (err != nil) != wantErr || err != nil && !strings.Contains(err.Error(), "ended before the reply finished") {
			t.Errorf("stream ending %q: err %v", end, err)
		}
	}
}

func TestHostedRequestMasksToolArguments(t *testing.T) {
	var body []byte
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { body, _ = io.ReadAll(r.Body) }))
	defer s.Close()
	call := func(args string) ToolCall {
		c := ToolCall{ID: "1", Type: "function"}
		c.Function.Name, c.Function.Arguments = "run_shell", args
		return c
	}
	aws, pem := `{"command":"use AKIAABCDEFGHIJKLMNOP"}`, `{"command":"echo -----BEGIN RSA PRIVATE KEY-----MIIabc"}`
	msgs := []Msg{{Role: "assistant", ToolCalls: []ToolCall{call(aws), call(pem)}}}
	(&Client{URL: s.URL, Key: "a-long-enough-key"}).Chat(context.Background(), msgs, nil, Params{})
	if strings.Contains(string(body), "AKIA") || strings.Contains(string(body), "MIIabc") {
		t.Fatalf("a key went out: %s", body)
	}
	var sent struct{ Messages []Msg }
	json.Unmarshal(body, &sent)
	for _, c := range sent.Messages[0].ToolCalls {
		if !json.Valid([]byte(c.Function.Arguments)) {
			t.Fatalf("arguments no longer JSON: %s", c.Function.Arguments)
		}
	}
	if msgs[0].ToolCalls[0].Function.Arguments != aws {
		t.Fatal("the caller's messages changed")
	}
}

// A rate-limited or busy server is asked again, after the time it names; a used-up quota and other errors aren't.
func TestBusyServerIsAskedAgain(t *testing.T) {
	old := busyWait
	busyWait = time.Millisecond
	defer func() { busyWait = old }()
	for _, c := range []struct {
		codes []int // then 200
		after string
		asked int
		ok    bool
	}{
		{[]int{429, 503, 529}, "", 4, true},
		{[]int{429}, "0", 2, true},
		{[]int{429}, "86400", 1, false},
		{[]int{400}, "", 1, false},
		{[]int{429, 429, 429, 429, 429, 429, 429, 429, 429, 429}, "", busyTries + 1, false},
	} {
		n := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			if n++; !strings.Contains(string(b), "hello") {
				t.Error("asked again without the request's body")
			}
			if n <= len(c.codes) {
				if c.after != "" {
					w.Header().Set("Retry-After", c.after)
				}
				w.WriteHeader(c.codes[n-1])
				return
			}
			w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"hi"}}]}`))
		}))
		rep, err := (&Client{URL: srv.URL}).Chat(context.Background(), []Msg{{Role: "user", Content: "hello"}}, nil, Params{})
		srv.Close()
		if n != c.asked || (err == nil) != c.ok || c.ok && rep.Msg.Content != "hi" {
			t.Errorf("%v: asked %d times, %v", c, n, err)
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) }))
	defer srv.Close()
	busyWait = 10 * time.Second // Esc does not wait for it
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := (&Client{URL: srv.URL}).Chat(ctx, []Msg{{Role: "user", Content: "hello"}}, nil, Params{}); err == nil || time.Since(start) > 5*time.Second {
		t.Fatalf("%v after %v", err, time.Since(start))
	}
}

// A reply llama-server can't parse is asked for again, streamed or not, but not for ever.
func TestGarbledReplyIsAskedForAgain(t *testing.T) {
	const bad = `{"error":{"code":500,"message":"The model produced output that does not match the expected peg-native format","type":"server_error"}}`
	for _, stream := range []bool{false, true} {
		for fails, ok := range map[int]bool{2: true, 9: false} {
			n := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if n++; n > fails {
					w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"hi"}}]}`))
				} else if stream {
					w.Header().Set("Content-Type", "text/event-stream")
					io.WriteString(w, "data: "+bad+"\n\n")
				} else {
					w.WriteHeader(500)
					io.WriteString(w, bad)
				}
			}))
			c := &Client{URL: srv.URL}
			if stream {
				c.Stream = func(bool, string) {}
			}
			rep, err := c.Chat(context.Background(), []Msg{{Role: "user", Content: "hello"}}, nil, Params{})
			srv.Close()
			if n != 3 || (err == nil) != ok || ok && rep.Msg.Content != "hi" {
				t.Errorf("stream %v, %d fails: asked %d times, %v", stream, fails, n, err)
			}
		}
	}
}

// A server that worked and then goes down, also in the middle of a reply, is waited for; one that never answered isn't.
func TestRestartedServerIsWaitedFor(t *testing.T) {
	old := busyWait
	busyWait = 20 * time.Millisecond
	defer func() { busyWait = old }()
	ask := func(url string) (Reply, error) {
		return (&Client{URL: url, Stream: func(bool, string) {}}).Chat(context.Background(), []Msg{{Role: "user", Content: "hello"}}, nil, Params{})
	}
	n := 0
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		if n++; n == 2 || n > 3 { // dies while it writes
			io.WriteString(w, `data: {"choices":[{"delta":{"content":"ha"}}]}`+"\n\n")
			return
		}
		io.WriteString(w, `data: {"choices":[{"delta":{"content":"whole"},"finish_reason":"stop"}]}`+"\n\n")
	})
	srv := httptest.NewServer(h)
	addr := srv.Listener.Addr().String()
	for i := 1; i <= 2; i++ {
		if rep, err := ask(srv.URL); err != nil || rep.Msg.Content != "whole" {
			t.Fatalf("%d: %+v, %v", i, rep, err)
		}
	}
	srv.Close()
	n = 0
	go func() {
		time.Sleep(60 * time.Millisecond)
		l, err := net.Listen("tcp", addr)
		if err != nil {
			t.Error(err)
			return
		}
		go http.Serve(l, h)
	}()
	if rep, err := ask("http://" + addr); err != nil || rep.Msg.Content != "whole" {
		t.Fatalf("after a restart: %+v, %v", rep, err)
	}
	n = 3 // every reply is cut now: given up after 3, each costs a whole reply
	if _, err := ask("http://" + addr); err == nil || n != 6 {
		t.Fatalf("cut every time: %v after %d", err, n-3)
	}
	start := time.Now()
	if _, err := ask("http://127.0.0.1:1"); err == nil || time.Since(start) > time.Second {
		t.Fatalf("never up: %v after %v", err, time.Since(start))
	}
}

// Gemini 3 signs every function call (extra_content.google.thought_signature) and refuses the
// next request if the signature is not echoed back verbatim. Other providers get no such field.
func TestGeminiThoughtSignatureRoundTrips(t *testing.T) {
	const sig = `{"google":{"thought_signature":"sig-abc123"}}`
	reply := strings.Replace(toolReply, `"arguments":"{\"command\":\"ls\"}"}}`,
		`"arguments":"{\"command\":\"ls\"}"},"extra_content":`+sig+`}`, 1)
	var bodies []string
	transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(b))
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}},
			Body: io.NopCloser(strings.NewReader(reply))}, nil
	})
	c := &Client{URL: "https://generativelanguage.googleapis.com/v1beta/openai", Key: "k",
		Model: "models/gemini-3.5-flash-lite", HTTP: &http.Client{Transport: transport}}
	rep, err := c.Chat(context.Background(), []Msg{{Role: "user", Content: "ls"}}, tools, params)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(rep.Msg.ToolCalls[0].ExtraContent); got != sig {
		t.Fatalf("signature dropped from the reply: %q", got)
	}
	hist := []Msg{{Role: "user", Content: "ls"}, rep.Msg,
		{Role: "tool", ToolCallID: "c1", Content: "file.txt"}}
	if _, err := c.Chat(context.Background(), hist, tools, params); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(bodies[1], `"extra_content":`+sig) {
		t.Fatalf("signature not echoed back to Gemini: %s", bodies[1])
	}
	c.URL = "https://api.openai.com/v1" // switching provider: the Google field stays behind
	if _, err := c.Chat(context.Background(), hist, tools, params); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(bodies[2], "extra_content") || strings.Contains(bodies[2], "sig-abc123") {
		t.Fatalf("extra_content sent to a non-Google provider: %s", bodies[2])
	}
	if len(hist[1].ToolCalls[0].ExtraContent) == 0 {
		t.Fatal("the caller's history was modified")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// The signature also survives streaming, where it may arrive in a later chunk than the call.
func TestStreamKeepsThoughtSignature(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"type\":\"function\",\"function\":{\"name\":\"run_shell\",\"arguments\":\"{}\"}}]}}]}\n\n")
		fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"extra_content\":{\"google\":{\"thought_signature\":\"sig-stream\"}}}]},\"finish_reason\":\"tool_calls\"}]}\n\n")
		fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer srv.Close()
	c := &Client{URL: srv.URL, Stream: func(bool, string) {}}
	rep, err := c.Chat(context.Background(), []Msg{{Role: "user", Content: "x"}}, tools, Params{})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(rep.Msg.ToolCalls[0].ExtraContent); !strings.Contains(got, "sig-stream") {
		t.Fatalf("streamed signature dropped: %q", got)
	}
}

func TestTheNextModelTakesOverWhenOneFailsForGood(t *testing.T) {
	asked := 0
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		http.Error(w, `{"error":{"message":"invalid key sk-SECRETSECRET"}}`, http.StatusUnauthorized)
	}))
	defer bad.Close()
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(toolReply)) }))
	defer good.Close()
	var said []string
	c := &Client{URL: bad.URL + "/v1", Model: "big", Key: "sk-SECRETSECRET", Next: &Client{URL: good.URL + "/v1", Model: "small"},
		Fell: func(why string) { said = append(said, why) }}
	msgs := []Msg{{Role: "user", Content: "hi"}}
	for range 2 { // the second time the one that failed is not asked again
		if _, err := c.Chat(context.Background(), msgs, tools, params); err != nil {
			t.Fatal(err)
		}
	}
	if asked != 1 || len(said) != 1 || !strings.Contains(said[0], "big failed") || !strings.Contains(said[0], "going on with small") || strings.Contains(said[0], "SECRET") {
		t.Errorf("asked the failed one %d times, said %q", asked, said)
	}
	down.Delete(c.URL + " big") // its time is over: it is asked first again
	if c.Chat(context.Background(), msgs, tools, params); asked != 2 {
		t.Errorf("asked %d times", asked)
	}

	// a request the server refuses for what is in it stays with its model: nothing is said, nothing marked
	long := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":{"message":"context length exceeded"}}`, http.StatusBadRequest)
	}))
	defer long.Close()
	full := &Client{URL: long.URL + "/v1", Model: "full", Next: c.Next, Fell: func(why string) { said = append(said, why) }}
	if _, err := full.Chat(context.Background(), msgs, tools, params); err == nil || !strings.Contains(err.Error(), "HTTP 400") || strings.Contains(err.Error(), "before it") || len(said) != 2 {
		t.Errorf("a request that is too long: %v, said %q", err, said)
	}
	if _, marked := down.Load(full.URL + " full"); marked {
		t.Error("marked as down for its own request")
	}

	// a user who stops the job gets no other model; and when all fail, the error names each
	stopped, stop := context.WithCancel(context.Background())
	stop()
	worse := &Client{URL: bad.URL + "/v2", Model: "a", Next: &Client{URL: bad.URL + "/v3", Model: "b"}}
	if _, err := worse.Chat(stopped, msgs, tools, params); err == nil || asked != 2 {
		t.Errorf("after a stop: %v, asked %d", err, asked)
	}
	if _, err := worse.Chat(context.Background(), msgs, tools, params); err == nil || !strings.Contains(err.Error(), "before it a:") || asked != 4 {
		t.Errorf("all fail: %v, asked %d", err, asked)
	}
}
