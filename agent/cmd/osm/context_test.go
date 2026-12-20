package main

import (
	"encoding/json"
	"strings"
	"testing"

	"osm/internal/model"
)

func TestContextReportNamesTheBigParts(t *testing.T) {
	call := func(id, name string) model.ToolCall {
		c := model.ToolCall{ID: id, Type: "function"}
		c.Function.Name, c.Function.Arguments = name, `{"x":1}`
		return c
	}
	msgs := []model.Msg{
		{Role: "system", Content: strings.Repeat("s", 400)},
		{Role: "user", Content: strings.Repeat("u", 400)},
		{Role: "assistant", ToolCalls: []model.ToolCall{call("a", "run_shell"), call("b", "read")}},
		{Role: "tool", ToolCallID: "a", Content: strings.Repeat("o", 4000)},
		{Role: "tool", ToolCallID: "b", Content: strings.Repeat("r", 800)},
	}
	out := strings.Join(contextReport(msgs, json.RawMessage(strings.Repeat("x", 1200)), 2000, 16000), "\n")
	frees := "/compact frees ≈ " + kilo((chars(msgs)-chars(compact(msgs)))/4)
	for _, want := range []string{"system         ≈ 100", "tool results   ≈ 1.2k  largest: run_shell ≈ 1.0k, read ≈ 200",
		"tool schemas   ≈ 300", "last reply: 2.0k of 16.0k", frees} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
}
