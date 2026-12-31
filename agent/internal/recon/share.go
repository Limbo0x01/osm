package recon

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
)

// A map as a file for somebody else's osm (Share), and such a file taken in (Import), so that two people work on one target.

const (
	MaxShare  = 16 << 20 // bytes of a file that Import reads
	maxAssets = 50000
	maxSteps  = 50000
)

var (
	shareURL = regexp.MustCompile(`https?://[^\s'"<>|;)\\]+`)
	stepTool = regexp.MustCompile(`^[a-z_]{1,30}$`)
	fromRE   = regexp.MustCompile(`[^A-Za-z0-9._-]+`)
	kinds    = []string{"org", "domain", "host", "ip", "asn", "range", "tenant", "repo"}
	states   = []string{"open", "done", "empty", "failed", "dropped", "yes", "no"}
)

// bare: the addresses in text without what gives access or names a person: no user, no fragment, parameters without values.
func bare(text string) string {
	var out []string
	for _, s := range shareURL.FindAllString(text, 300) {
		u, err := url.Parse(s)
		if err != nil || u.Host == "" {
			continue
		}
		var q []string
		for k := range u.Query() {
			q = append(q, url.QueryEscape(k)+"=")
		}
		slices.Sort(q)
		u.User, u.Fragment, u.RawFragment, u.RawQuery = nil, "", "", strings.Join(q, "&")
		if s = u.String(); !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return strings.Join(out, " ")
}

// reduce leaves of a step what may travel in a file: a lookup in public sources whole, of anything else only its
// addresses and the status. What a request sent and what came back hold cookies and logins.
func (s *Step) reduce() {
	if s.Tool == Burp { // addresses already; kept only in the form ImportBurp gives them
		if host, kind := Normal(strings.TrimPrefix(s.Input, "burp ")); kind == "" || s.Input != "burp "+host {
			s.Input = ""
		}
		lines := slices.DeleteFunc(strings.Split(s.Out, "\n"), func(l string) bool { return len(l) > burpLine || !burpRE.MatchString(l) })
		s.Out = strings.Join(lines, "\n")
	} else if !strings.HasPrefix(s.Tool, "recon_") {
		s.Input, s.Out = bare(s.Input+"\n"+s.Out), codeRE.FindString(s.Out)+downRE.FindString(s.Out)
	}
}

// Share is the map as a file for another osm. What a request sent and what came back stay here, cookies and logins are in
// there: of such a step only its addresses and the status go along. mask runs over every other text and takes out secrets.
func (m *Map) Share(mask func(string) string) ([]byte, error) {
	m.mu.Lock()
	b, err := json.Marshal(m)
	m.mu.Unlock()
	var o Map
	if err == nil {
		err = json.Unmarshal(b, &o)
	}
	if err != nil {
		return nil, err
	}
	each := func(l []string) {
		for i := range l {
			l[i] = mask(l[i])
		}
	}
	for i := range o.Steps {
		s := &o.Steps[i]
		s.reduce()
		s.Input, s.Out = mask(s.Input), mask(s.Out)
	}
	for _, a := range o.Assets {
		a.Why = mask(a.Why)
		each(a.Notes)
		each(a.Sources)
	}
	for _, l := range o.Leads {
		l.Why, l.Result, l.Proof = mask(l.Why), mask(l.Result), mask(l.Proof)
	}
	for i := range o.Memory {
		o.Memory[i].Text, o.Memory[i].Proof = mask(o.Memory[i].Text), mask(o.Memory[i].Proof)
	}
	code := map[string]map[string]time.Time{}
	for page, says := range o.Code {
		p := cmp.Or(bare(page), mask(page))
		for what, at := range says {
			if code[p] == nil {
				code[p] = map[string]time.Time{}
			}
			code[p][mask(what)] = at
		}
	}
	if o.Code = code; len(code) == 0 {
		o.Code = nil
	}
	return json.MarshalIndent(&o, "", " ")
}

// plain: s as text that is safe to show and to store: no control or invisible characters, at most most runes.
func plain(s string, most int) string {
	s = strings.Map(func(r rune) rune {
		if r != '\n' && r != '\t' && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r)) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	if r := []rune(s); len(r) > most {
		s = string(r[:most])
	}
	return s
}

func word(s string, most int) string { return strings.Join(strings.Fields(plain(s, most)), " ") }

// shared reads a file that Share wrote, and says no to what is none.
func shared(b []byte) (*Map, error) {
	if len(b) > MaxShare {
		return nil, errors.New("that file is too large for a map")
	}
	var o Map
	if err := json.Unmarshal(b, &o); err != nil || len(o.Assets) == 0 {
		return nil, errors.New("that is no map of osm: export one from the graph of another osm")
	}
	if len(o.Assets) > maxAssets || len(o.Steps) > maxSteps || len(o.Links) > 4*maxAssets || len(o.Leads) > maxAssets || len(o.Memory) > maxAssets || len(o.Code) > maxAssets {
		return nil, errors.New("that map is too large to take in")
	}
	return &o, nil
}

// Of says whose map the file is, for one that is taken in where no target is named yet.
func Of(b []byte) (string, error) {
	o, err := shared(b)
	if err != nil {
		return "", err
	}
	if o.Target == "" || o.Target != word(o.Target, 100) {
		return "", errors.New("that map names no target")
	}
	return o.Target, nil
}

// Import takes in a map that somebody else's osm wrote, and saves. from says who, for the notes. Nothing in the file is
// trusted: names must be names, texts are cut and cleaned, what its writer called proven is no proof here, an asset the
// writer named is not one the user named, and the scope stays the user's. It says what came in.
func (m *Map) Import(b []byte, from string) (string, error) {
	o, err := shared(b)
	if err != nil {
		return "", err
	}
	from = cmp.Or(strings.Trim(fromRE.ReplaceAllString(plain(from, 40), "-"), "-."), "a file")
	source := "import " + from

	m.mu.Lock()
	known := map[string]bool{}
	var assets []*Asset
	for _, a := range o.Assets {
		if a == nil || known[a.Name] || !slices.Contains(kinds, a.Kind) {
			continue
		}
		switch n, k := Normal(a.Name); {
		case k == "" && (a.Kind == "org" || a.Kind == "tenant" || a.Kind == "repo") && a.Name != "" && a.Name == word(a.Name, 100):
		case n == a.Name && (k == a.Kind || (k == "host" || k == "domain") && (a.Kind == "host" || a.Kind == "domain")):
		default:
			continue
		}
		switch a.Own {
		case Seed: // their user named it, this one didn't
			a.Own = Yes
		case Yes, Maybe, No:
		default:
			a.Own = Maybe
		}
		a.Why = word(a.Why, 300)
		for i := range a.Notes {
			a.Notes[i] = word(a.Notes[i], 300)
		}
		a.Notes = a.Notes[:min(len(a.Notes), 11)]
		if mine := m.idx[a.Name]; mine != nil && mine.Own != a.Own { // whose it is stays the user's call: theirs is a note
			a.Notes = append(a.Notes, word(source+" says whose: "+a.Own+". "+a.Why, 300))
			a.Own, a.Why = mine.Own, mine.Why
		}
		a.Sources = []string{source}
		known[a.Name] = true
		assets = append(assets, a)
	}
	o.Assets = assets
	for n := range m.idx {
		known[n] = true
	}
	o.Links = slices.DeleteFunc(o.Links, func(l Link) bool { return !known[l.From] || !known[l.To] || l.Rel == "" || l.Rel != word(l.Rel, 40) })
	o.Steps = slices.DeleteFunc(o.Steps, func(s Step) bool { return !stepTool.MatchString(s.Tool) })
	for i := range o.Steps {
		s := &o.Steps[i]
		s.reduce() // as Share wrote it; a file made by hand gets no more in
		s.Input, s.Out, s.Status = plain(s.Input, 2000), plain(s.Out, maxOut), word(s.Status, 10)
	}
	o.Leads = slices.DeleteFunc(o.Leads, func(l *Lead) bool {
		return l == nil || !slices.Contains(states, l.State) || l.Do != word(l.Do, 20) || l.Do == ""
	})
	for _, l := range o.Leads {
		l.About, l.Why, l.Result, l.Proof = word(l.About, 200), word(l.Why, 500), word(l.Result, 500), word(l.Proof, 500)
		l.By, l.Score = source, max(0, min(100, l.Score))
	}
	o.Leads = slices.DeleteFunc(o.Leads, func(l *Lead) bool { // a lead of the user's is closed by the user's own work only
		return slices.ContainsFunc(m.Leads, func(x *Lead) bool { return x.Do == l.Do && x.About == l.About })
	})
	oldest := map[string]time.Time{} // of the user's own conclusions: theirs come first when only three are kept
	for _, n := range m.Memory {
		if t, ok := oldest[n.About]; !n.Proven && (!ok || n.Time.Before(t)) {
			oldest[n.About] = n.Time
		}
	}
	for i := range o.Memory {
		n := &o.Memory[i]
		says := "imported from " + from + ": "
		if n.Proven {
			says = "imported from " + from + ", who calls it proven: "
		}
		n.About, n.Text, n.Proof, n.Proven = word(n.About, 200), says+plain(n.Text, 600), plain(n.Proof, 600), false
		if t, ok := oldest[n.About]; ok && !n.Time.Before(t) {
			n.Time = t.Add(-time.Second)
		}
	}
	code := map[string]map[string]time.Time{}
	for page, says := range o.Code {
		p := word(page, 300)
		if p == "" || len(says) > codeMost {
			continue
		}
		code[p] = map[string]time.Time{}
		for what, at := range says {
			code[p][word(what, 300)] = at
		}
	}
	o.Code = code
	assetsWas, stepsWas, notesWas := len(m.Assets), len(m.Steps), len(m.Memory)
	m.merge(o)
	said := fmt.Sprintf("imported from %s: %d new assets, %d steps and %d notes", from, len(m.Assets)-assetsWas, len(m.Steps)-stepsWas, max(0, len(m.Memory)-notesWas))
	m.mu.Unlock()
	return said, m.Save()
}
