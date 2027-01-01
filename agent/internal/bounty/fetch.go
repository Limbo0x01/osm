// Package bounty makes an osm scope of what a bug bounty program publishes, from the public dumps of bounty-targets-data
// (no key needed; private programs are not in them). Anything that isn't clearly a host or a network stays out.
package bounty

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"
)

// Source is where the data comes from, for the user.
const Source = "github.com/arkadiyt/bounty-targets-data"

// where the dumps are, and what says when one last changed; tests put a server of their own here
var (
	DataURL    = "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/%s_data.json"
	ChangedURL = "https://api.github.com/repos/arkadiyt/bounty-targets-data/commits?per_page=1&path=data/%s_data.json"
	maxData    = 100 << 20 // the largest, HackerOne's, has 20 MB
)

var platforms = map[string]string{"h1": "hackerone", "hackerone": "hackerone", "bugcrowd": "bugcrowd", "intigriti": "intigriti", "yeswehack": "yeswehack"}

const usage = "name a public program: h1:HANDLE, bugcrowd:HANDLE, intigriti:HANDLE, yeswehack:HANDLE, or its address, e.g. https://hackerone.com/acme"

type Program struct {
	Platform, Handle, Name string
	Changed                time.Time // when the data last changed; zero if unknown
	Scope
}

// record is one program of a dump. Its targets are read strictly, and only for the program asked for.
type record struct {
	Handle   string          `json:"handle"`
	Company  string          `json:"company_handle"`
	ID       any             `json:"id"`
	Name     string          `json:"name"`
	URL      string          `json:"url"`
	State    string          `json:"submission_state"`
	Status   string          `json:"status"`
	Disabled bool            `json:"disabled"`
	Targets  json.RawMessage `json:"targets"`
}

func (r record) handle(platform string) string {
	switch platform {
	case "bugcrowd":
		return path.Base(r.URL)
	case "intigriti":
		return r.Company + "/" + r.Handle
	case "yeswehack":
		s, _ := r.ID.(string)
		return s
	}
	return r.Handle
}

func parseRef(ref string) (platform, handle string, err error) {
	if u, err := url.Parse(ref); err == nil && u.Host != "" {
		name, tld, _ := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(u.Host), "www."), "app."), ".")
		p := slices.DeleteFunc(strings.Split(u.Path, "/"), func(s string) bool {
			return s == "" || s == "programs" || s == "engagements" || s == "researcher"
		})
		n := 1
		if name == "intigriti" {
			n = 2
		}
		if platforms[name] == name && tld == "com" && len(p) >= n {
			return name, strings.Join(p[:n], "/"), nil
		}
		return "", "", errors.New(usage)
	}
	p, h, _ := strings.Cut(ref, ":")
	if platform = platforms[strings.ToLower(p)]; platform == "" || h == "" || strings.ContainsAny(h, " \t") {
		return "", "", errors.New(usage)
	}
	return platform, h, nil
}

// Fetch downloads the platform's dump and reads the scope of one program out of it. With an error, a program that isn't
// nil says what was found all the same.
func Fetch(ctx context.Context, ref string) (*Program, error) {
	platform, handle, err := parseRef(ref)
	if err != nil {
		return nil, err
	}
	b, err := get(ctx, fmt.Sprintf(DataURL, platform), maxData)
	if err != nil {
		return nil, err
	}
	var all []record
	if err := json.Unmarshal(b, &all); err != nil {
		return nil, fmt.Errorf("the data of %s is damaged or has a new format: %w", platform, err)
	}
	r, err := find(all, platform, handle)
	if err != nil {
		return nil, err
	}
	if r.Disabled || cmp.Or(r.State, r.Status, "open") != "open" {
		return nil, fmt.Errorf("the program %s isn't open", r.handle(platform))
	}
	p := &Program{Platform: platform, Handle: r.handle(platform), Name: r.Name}
	if p.Scope, err = convert(platform, r.Targets); err != nil {
		return p, err
	}
	var commits []struct {
		Commit struct{ Committer struct{ Date time.Time } }
	}
	if b, err := get(ctx, fmt.Sprintf(ChangedURL, platform), 1<<20); err == nil && json.Unmarshal(b, &commits) == nil && len(commits) > 0 {
		p.Changed = commits[0].Commit.Committer.Date
	}
	return p, nil
}

func find(all []record, platform, handle string) (record, error) {
	var hits []record
	var names, near []string
	for _, r := range all {
		h := r.handle(platform)
		if strings.EqualFold(h, handle) || platform == "intigriti" && (strings.EqualFold(r.Handle, handle) || strings.EqualFold(r.Company, handle)) {
			hits, names = append(hits, r), append(names, h)
		}
		if a, b := strings.ToLower(h), strings.ToLower(handle); len(near) < 8 && len(a) > 2 && len(b) > 2 && (strings.Contains(a, b) || strings.Contains(b, a) || a[:3] == b[:3]) {
			near = append(near, h)
		}
	}
	switch {
	case len(hits) == 1:
		return hits[0], nil
	case len(hits) > 1:
		return record{}, fmt.Errorf("%s has several programs of that name: %s", platform, strings.Join(names, ", "))
	case len(near) > 0:
		return record{}, fmt.Errorf("%s has no public program %s. Close to it: %s", platform, handle, strings.Join(near, ", "))
	}
	return record{}, fmt.Errorf("%s has no public program %s (private ones are not in the data: set their scope by hand)", platform, handle)
}

// get fetches all of an address or fails: half a list could miss the exclusions.
func get(ctx context.Context, from string, most int) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", from, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "osm")
	c := &http.Client{Timeout: 2 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answers %s", req.URL.Host, r.Status)
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, int64(most)+1))
	if err == nil && len(b) > most {
		err = fmt.Errorf("%s sent more than %d MB", req.URL.Host, most>>20)
	}
	return b, err
}

// target is an entry of any of the four platforms. A field that isn't here is an error: it could change what an entry means.
type target struct {
	Identifier  *string `json:"asset_identifier"` // HackerOne
	AssetType   *string `json:"asset_type"`
	Submission  *bool   `json:"eligible_for_submission"`
	Instruction string  `json:"instruction"`
	Target      *string `json:"target"` // Bugcrowd, YesWeHack
	Type        *string `json:"type"`   // all but HackerOne
	URI         string  `json:"uri"`
	Name        string  `json:"name"`
	IPAddress   string  `json:"ipAddress"`
	Endpoint    *string `json:"endpoint"` // Intigriti
	Description string  `json:"description"`

	Bounty          any `json:"eligible_for_bounty"` // known, and nothing to the scope
	Severity        any `json:"max_severity"`
	Availability    any `json:"availability_requirement"`
	Confidentiality any `json:"confidentiality_requirement"`
	Integrity       any `json:"integrity_requirement"`
	Impact          any `json:"impact"`
}

// entry is a target in one form. note is what the program says about it, more is other text that can name it.
type entry struct {
	id, kind, note, more string
	out                  bool
}

func entries(platform string, raw []byte) (es []entry, err error) {
	var ts struct {
		In  *[]target `json:"in_scope"`
		Out *[]target `json:"out_of_scope"`
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&ts); err != nil {
		return nil, fmt.Errorf("the program's scope has a new format: %w", err)
	}
	if ts.In == nil || ts.Out == nil {
		return nil, errors.New("the program's scope has a new format: a list is missing")
	}
	for i, list := range [][]target{*ts.In, *ts.Out} {
		for _, t := range list {
			id, kind, out := t.Target, t.Type, i == 1
			switch platform {
			case "hackerone":
				id, kind = t.Identifier, t.AssetType
				if t.Submission == nil {
					return nil, errors.New("the program's scope has a new format: an entry doesn't say whether it is in scope")
				}
				out = out || !*t.Submission
			case "intigriti":
				id = t.Endpoint
				if kind == nil { // some have none
					kind = new(string)
				}
			}
			if id == nil || kind == nil {
				return nil, errors.New("the program's scope has a new format: an entry without a name or a type")
			}
			es = append(es, entry{*id, strings.ToLower(*kind), strings.TrimSpace(t.Instruction + t.Description + t.Name), t.URI + " " + t.IPAddress, out})
		}
	}
	return es, nil
}
