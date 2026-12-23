package tools

import (
	"strings"
	"testing"

	"osm/internal/caido"
)

func TestCaidoDocsFindThePage(t *testing.T) {
	if n := len(caidoDocs()); n < 500 {
		t.Fatalf("%d sections", n)
	}
	for q, page := range map[string]string{
		"how do I intercept and edit a request": "intercept", "install the CA certificate in firefox": "certificate", "match and replace a header": "match_replace",
		"automate payloads brute force": "automate", "HTTPQL operators": "httpql", "create a convert workflow": "workflow", "delete a project": "project", "invisible proxy": "invisible",
	} {
		hit := ""
		for _, d := range searchDocs(q)[:3] {
			hit += d.title() + "\n"
		}
		if !strings.Contains(strings.ToLower(hit), page) {
			t.Errorf("%s: %s", q, hit)
		}
	}
	tl := newTools(t, true)
	tl.Extra = &Extra{Caido: &caido.Client{}}
	if out := call(tl, "caido_docs", map[string]string{"query": "scopes"}).Out; len([]rune(out)) > MaxOut || !strings.Contains(out, "More, to search by title:") {
		t.Errorf("%d chars: %s", len(out), out)
	}
	if out := call(tl, "caido_docs", map[string]string{"query": "zzzqqq"}).Out; !strings.HasPrefix(out, "(") {
		t.Error(out)
	}
}
