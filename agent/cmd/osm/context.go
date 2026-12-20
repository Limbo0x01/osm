package main

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"osm/internal/model"
)

// contextReport: what fills the context window, part by part, estimated at 4 chars per token (the last reply's
// real total from the server, when known). schema nil: no tools known yet (no job since /resume).
func contextReport(msgs []model.Msg, schema json.RawMessage, used, win int) []string {
	head := "context (≈ 4 chars per token)"
	if used > 0 {
		head += "; last reply: " + kilo(used) + " of " + map[bool]string{true: kilo(win), false: "unknown"}[win > 0]
	}
	var system, talk, results int
	tool := map[string]string{} // call id -> tool name
	type res struct {
		name string
		n    int
	}
	var big []res
	for _, m := range msgs {
		for _, c := range m.ToolCalls {
			tool[c.ID] = c.Function.Name
			talk += len(c.Function.Arguments)
		}
		switch m.Role {
		case "system":
			system += len(m.Content)
		case "tool":
			results += len(m.Content)
			big = append(big, res{cmp.Or(tool[m.ToolCallID], "?"), len(m.Content)})
		default:
			talk += len(m.Content) + len(m.Reasoning)
		}
	}
	slices.SortStableFunc(big, func(a, b res) int { return b.n - a.n })
	line := func(label string, n int) string { return fmt.Sprintf("  %-14s ≈ %s", label, kilo(n/4)) }
	r := line("tool results", results)
	if len(big) > 0 {
		var l []string
		for _, b := range big[:min(3, len(big))] {
			l = append(l, b.name+" ≈ "+kilo(b.n/4))
		}
		r += "  largest: " + strings.Join(l, ", ")
	}
	out := []string{head, line("system", system), line("conversation", talk), r}
	if schema != nil {
		out = append(out, line("tool schemas", len(schema)))
	}
	return append(out, line("/compact frees", chars(msgs)-chars(compact(msgs))))
}
