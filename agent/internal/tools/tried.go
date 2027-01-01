package tools

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Test-result memory: what prove_xss already tried in this workspace, so the model doesn't spend steps and requests
// repeating an identical attempt. One JSON line per attempt in tried-xss.jsonl beside the workspace notes file:
// host, path, spot (parameter/field/fragment/path), payload shape, verdict, time. No account data, no headers,
// no cookies, no other parameter values.

var fieldRE = regexp.MustCompile(`"?([A-Za-z0-9_-]+)"?\s*[:=]`)

const triedMost = 500 // attempts kept; oldest fall off

type attempt struct {
	Host    string `json:"host"`
	Path    string `json:"path"`
	Spot    string `json:"spot"`
	Shape   string `json:"shape"`
	Verdict string `json:"verdict"` // PROVEN or NOT PROVEN
	When    string `json:"when"`
}

func (a attempt) key() string { return a.Host + "\x00" + a.Path + "\x00" + a.Spot + "\x00" + a.Shape }

// triedFile: beside the workspace notes file, so each workspace remembers its own tests; "" = nowhere to keep it.
func (t *Tools) triedFile() string {
	if t.Extra == nil || t.Extra.Memory == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(t.Extra.Memory), "tried-xss.jsonl")
}

func readAttempts(path string) []attempt {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []attempt
	for _, l := range strings.Split(string(b), "\n") {
		var a attempt
		if json.Unmarshal([]byte(l), &a) == nil && a.Host != "" {
			out = append(out, a)
		}
	}
	return out
}

// recordAttempt saves one attempt, replacing an identical earlier one, bounded to the newest triedMost.
func recordAttempt(path string, a attempt) {
	if path == "" {
		return
	}
	var kept []attempt
	for _, old := range readAttempts(path) {
		if old.key() != a.key() {
			kept = append(kept, old)
		}
	}
	kept = append(kept, a)
	if len(kept) > triedMost {
		kept = kept[len(kept)-triedMost:]
	}
	var b strings.Builder
	for _, x := range kept {
		line, _ := json.Marshal(x)
		b.Write(line)
		b.WriteByte('\n')
	}
	if os.MkdirAll(filepath.Dir(path), 0o700) == nil {
		os.WriteFile(path, []byte(b.String()), 0o600)
	}
}

// shapeOf names the payload shape around the marker, so the same shape in the same spot counts as the same test
// even when the surrounding address differs in other parameters.
func shapeOf(s string) string {
	s = strings.ToLower(s)
	if d, err := url.QueryUnescape(s); err == nil {
		s = d
	}
	if i := strings.Index(s, marker); i >= 0 && strings.Contains(s[:i], "</script") {
		return "context-break"
	}
	switch {
	case strings.Contains(s, "<script"):
		return "script"
	case strings.Contains(s, "<svg"):
		return "svg"
	case strings.Contains(s, "<details"):
		return "details"
	case strings.Contains(s, "<img"):
		return "img"
	case strings.Contains(s, "javascript:"):
		return "javascript:"
	case strings.Contains(s, "onerror") || strings.Contains(s, "onload") || strings.Contains(s, "ontoggle") || strings.Contains(s, "onmouseover") || strings.Contains(s, "onfocus"):
		return "event-handler"
	case strings.Contains(s, `"`+marker) || strings.Contains(s, "'"+marker):
		return "attribute-breakout"
	default:
		return "bare"
	}
}

// spotOf: where the marker sits — a parameter or field name, "fragment", or "path".
func spotOf(rawURL, body string) string {
	if u, err := url.Parse(rawURL); err == nil {
		for name, vs := range u.Query() {
			for _, v := range vs {
				if strings.Contains(v, marker) {
					return name
				}
			}
		}
		if strings.Contains(u.Fragment, marker) {
			return "fragment"
		}
		if strings.Contains(u.Path, marker) {
			return "path"
		}
	}
	if i := strings.Index(body, marker); i > 0 { // the last field name before it: "q":"…{{osm}}" or q=…{{osm}}
		if m := fieldRE.FindAllStringSubmatch(body[:i], -1); len(m) > 0 {
			return m[len(m)-1][1]
		}
	}
	return "body"
}

// attemptOf builds the record for a prove_xss call (the inject address for a stored one, else the view address).
func attemptOf(viewURL, injectURL, body string) attempt {
	raw := viewURL
	if injectURL != "" {
		raw = injectURL
	}
	a := attempt{Spot: spotOf(raw, body), Shape: shapeOf(raw + body), When: time.Now().UTC().Format("2006-01-02")}
	if u, err := url.Parse(raw); err == nil {
		a.Host, a.Path = strings.ToLower(u.Host), u.Path
	}
	if a.Path == "" {
		a.Path = "/"
	}
	return a
}

// triedBefore: the recorded identical attempt, if any.
func (t *Tools) triedBefore(a attempt) (attempt, bool) {
	for _, old := range readAttempts(t.triedFile()) {
		if old.key() == a.key() {
			return old, true
		}
	}
	return attempt{}, false
}

// triedSummary: a compact already-tried list for the model, newest last, bounded.
func triedSummary(path string, most int) string {
	all := readAttempts(path)
	if len(all) == 0 {
		return ""
	}
	if len(all) > most {
		all = all[len(all)-most:]
	}
	var b strings.Builder
	b.WriteString("Already tried with prove_xss in this workspace (don't repeat these; move to untried spots or shapes):")
	for _, a := range all {
		fmt.Fprintf(&b, "\n- %s%s %s %s: %s (%s)", a.Host, a.Path, a.Spot, a.Shape, a.Verdict, a.When)
	}
	return b.String()
}
