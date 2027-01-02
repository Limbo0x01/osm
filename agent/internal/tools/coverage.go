package tools

import (
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// Coverage ledger: which endpoint/parameter/bug-class tuples were already
// tested in this workspace, so the model spends steps on what is untested
// instead of repeating itself. One JSON line per test in coverage.jsonl
// beside the workspace notes file; prove_xss attempts in tried-xss.jsonl
// count as xss coverage too. Patterns and names only, never values.

const coverageMost = 1000

var coverageMu sync.Mutex // helpers record in parallel, and each record rewrites the file

type coverageRecord struct {
	Pattern string `json:"pattern"` // host + path, id segments as {id}
	Param   string `json:"param"`   // parameter name, "{id}" for a path id, "" for the endpoint
	Class   string `json:"class"`   // xss, access-control, open-redirect, ...
	Verdict string `json:"verdict"` // PROVEN or NOT PROVEN
	When    string `json:"when"`
}

func (r coverageRecord) key() string { return r.Pattern + "\x00" + r.Param + "\x00" + r.Class }

// coverageFile: beside the workspace notes file; "" = nowhere to keep it.
func (t *Tools) coverageFile() string {
	if t.Extra == nil || t.Extra.Memory == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(t.Extra.Memory), "coverage.jsonl")
}

// coveragePattern: host + path with object-id segments folded to {id}.
func coveragePattern(u *url.URL) string {
	segs := strings.Split(u.Path, "/")
	for i, s := range segs {
		if uuidRE.MatchString(s) || idDigitsRE.MatchString(s) && !isYear(s) {
			segs[i] = "{id}"
		}
	}
	return u.Host + strings.Join(segs, "/")
}

func readCoverage(path string) []coverageRecord {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []coverageRecord
	for _, l := range strings.Split(string(b), "\n") {
		var r coverageRecord
		if json.Unmarshal([]byte(l), &r) == nil && r.Pattern != "" {
			out = append(out, r)
		}
	}
	return out
}

// recordCoverage saves one tested tuple, replacing an identical earlier one.
func recordCoverage(path string, r coverageRecord) {
	if path == "" {
		return
	}
	coverageMu.Lock()
	defer coverageMu.Unlock()
	if r.When == "" {
		r.When = time.Now().UTC().Format(time.RFC3339)
	}
	var kept []coverageRecord
	for _, old := range readCoverage(path) {
		if old.key() != r.key() {
			kept = append(kept, old)
		}
	}
	kept = append(kept, r)
	if len(kept) > coverageMost {
		kept = kept[len(kept)-coverageMost:]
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

// coverageCandidates: tight tuples worth testing, from collected addresses.
// An id segment or id parameter suggests access-control, a redirect-named
// parameter open-redirect, any other query parameter xss. Nothing else is
// guessed, so ordinary addresses stay quiet.
func coverageCandidates(addresses []string) []coverageRecord {
	seen := map[string]bool{}
	var out []coverageRecord
	add := func(r coverageRecord) {
		if !seen[r.key()] {
			seen[r.key()] = true
			out = append(out, r)
		}
	}
	for _, raw := range addresses {
		if f := strings.Fields(raw); len(f) > 0 {
			raw = f[0]
		} else {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" || assetRE.MatchString(u.Path) {
			continue
		}
		pattern := coveragePattern(u)
		if strings.Contains(pattern, "{id}") {
			add(coverageRecord{Pattern: pattern, Param: "{id}", Class: "access-control"})
		}
		for name := range u.Query() {
			switch {
			case idParamRE.MatchString(name) || strings.HasSuffix(name, "Id"):
				add(coverageRecord{Pattern: pattern, Param: name, Class: "access-control"})
			case redirectNames[redirectName(name)]:
				add(coverageRecord{Pattern: pattern, Param: name, Class: "open-redirect"})
			default:
				add(coverageRecord{Pattern: pattern, Param: name, Class: "xss"})
			}
		}
	}
	slices.SortFunc(out, func(a, b coverageRecord) int { return strings.Compare(a.key(), b.key()) })
	return out
}

// coverageNext: candidates with no tested record yet. tried-xss attempts
// count as xss coverage for their host, path and spot.
func coverageNext(addresses []string, tested []coverageRecord, attempts []attempt) []coverageRecord {
	done := map[string]bool{}
	for _, r := range tested {
		done[r.key()] = true
	}
	for _, a := range attempts {
		u := &url.URL{Host: a.Host, Path: a.Path}
		done[coverageRecord{Pattern: coveragePattern(u), Param: a.Spot, Class: "xss"}.key()] = true
	}
	var out []coverageRecord
	for _, c := range coverageCandidates(addresses) {
		if !done[c.key()] {
			out = append(out, c)
		}
	}
	return out
}

// coverageNote is the untested-next note appended to crawl output.
func (t *Tools) coverageNote(addresses []string) string {
	next := coverageNext(addresses, readCoverage(t.coverageFile()), readAttempts(t.triedFile()))
	if len(next) == 0 {
		return ""
	}
	if len(next) > 12 {
		next = next[:12]
	}
	var lines []string
	for _, c := range next {
		line := c.Pattern
		if c.Param != "" && c.Param != "{id}" {
			line += "?" + c.Param + "="
		}
		lines = append(lines, line+"  untested: "+c.Class)
	}
	return "\n[osm] Coverage, untested next (from addresses already collected and this workspace's test ledger; work these before repeating a tested tuple):\n  " + strings.Join(lines, "\n  ")
}

// recordAccessCoverage: prove_access tested this address for access-control.
func (t *Tools) recordAccessCoverage(rawURL string, proven bool) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return
	}
	verdict := "NOT PROVEN"
	if proven {
		verdict = "PROVEN"
	}
	for _, c := range coverageCandidates([]string{rawURL}) { // under the names the untested list uses
		if c.Class == "access-control" {
			c.Verdict = verdict
			recordCoverage(t.coverageFile(), c)
		}
	}
}
