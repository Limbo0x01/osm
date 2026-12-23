package main

import (
	_ "embed"
	"strings"
)

//go:embed guide.md
var guideText string

// guide tells the model what it can't see for itself: its sandbox, and osm's commands, from the list /help shows.
func guide(home, scope, model string) string {
	var b strings.Builder
	b.WriteString(strings.NewReplacer("%HOME%", home, "%SCOPE%", scope, "%MODEL%", model).Replace(guideText))
	b.WriteString("Commands: ")
	for i, c := range commands {
		if i > 0 {
			b.WriteString(" | ")
		}
		b.WriteString(c.Label + " " + strings.ReplaceAll(c.Detail, "  ", ": "))
	}
	return b.String()
}
