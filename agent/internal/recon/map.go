// Package recon is the memory of an investigation: what belongs to a target, how each thing was found, and what is
// still worth doing. The tools fill it, its rules (rules.go) turn each discovery into the next questions, and the model
// decides. One JSON file per target, so that an investigation goes on in later sessions.
package recon

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// How sure it is that an asset is the target's.
const (
	Seed  = "seed"  // the user named it
	Yes   = "yes"   // a strong relation, or a verdict with proof
	Maybe = "maybe" // only a weak one: a name that matches, a shared certificate
	No    = "no"    // somebody else's
)

type Asset struct {
	Kind    string    `json:"kind"` // org, domain, host, ip, asn, range, tenant, repo
	Name    string    `json:"name"`
	Own     string    `json:"own"`
	Why     string    `json:"why,omitempty"` // of Own
	Sources []string  `json:"sources"`
	Notes   []string  `json:"notes,omitempty"`
	Seen    time.Time `json:"seen"` // first
}

type Link struct {
	From string `json:"from"`
	Rel  string `json:"rel"`
	To   string `json:"to"`
	Step int    `json:"step"`
}

// Step is one lookup or request. Status: ok, empty (it answered: nothing) or failed (it didn't answer: says nothing).
type Step struct {
	ID     int       `json:"id"`
	Time   time.Time `json:"time"`
	Tool   string    `json:"tool"`
	Input  string    `json:"input"`
	Status string    `json:"status"`
	Out    string    `json:"out"`
}

// Lead is something worth doing. With Guess it is a hypothesis, which ends in yes (with Proof) or no.
// State: open, done, empty, failed, dropped, yes, no.
type Lead struct {
	ID     int    `json:"id"`
	Do     string `json:"do"` // the lookup source, "probe", "cve", or "judge"
	About  string `json:"about"`
	Why    string `json:"why"`
	Score  int    `json:"score"` // 0 to 100
	Guess  bool   `json:"guess,omitempty"`
	By     string `json:"by"` // rule or agent
	State  string `json:"state"`
	Result string `json:"result,omitempty"`
	Proof  string `json:"proof,omitempty"`
	Step   int    `json:"step,omitempty"` // that closed it
}

// Fact is one thing a source said: From -Rel-> To. Note is about To. A fact without From only describes To.
type Fact struct{ From, Rel, To, Kind, Note string }

type Map struct {
	Target string    `json:"target"`
	Opened time.Time `json:"opened"` // this session
	Assets []*Asset  `json:"assets"`
	Links  []Link    `json:"links"`
	Steps  []Step    `json:"steps"`
	Leads  []*Lead   `json:"leads"`
	Memory []Note    `json:"memory,omitempty"`
	// what the browser code of a page said, and when first: "app.acme.com/shop" -> "call GET /api/orders/{id}" -> time
	Code map[string]map[string]time.Time `json:"code,omitempty"`

	InScope func(target string) bool `json:"-"` // the user's scope as it is now; nil = nothing is

	path string
	mu   sync.Mutex // helpers share the map
	idx  map[string]*Asset
	disk os.FileInfo // the file as this map last read or wrote it
}

const (
	maxHosts = 3000 // per domain; shortcut: more are counted by the source's own output only, raise it with a real store
	maxOut   = 3000 // of a step's output
	stale    = 7 * 24 * time.Hour
)

var slugRE = regexp.MustCompile(`[^a-z0-9.-]+`)

// Path: the map file of a target in dir.
func Path(dir, target string) string {
	return filepath.Join(dir, strings.Trim(slugRE.ReplaceAllString(strings.ToLower(target), "-"), ".-")+".json")
}

// Open continues the investigation of target, or starts it. target: a domain, AS123, or a company's name.
func Open(dir, target string) (*Map, error) {
	target = strings.Join(strings.Fields(target), " ")
	if p := filepath.Base(Path(dir, target)); p == ".json" || len(target) > 100 {
		return nil, fmt.Errorf("%q is no target: give a domain, an AS number or a company's name", target)
	}
	m := &Map{Target: target, path: Path(dir, target), idx: map[string]*Asset{}, Opened: time.Now().UTC()}
	m.disk, _ = os.Stat(m.path) // before the read: a change in between is seen when it saves
	b, err := os.ReadFile(m.path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		name, kind := Normal(target)
		if kind == "" {
			name, kind = target, "org"
		}
		m.Target = name
		m.add(Fact{To: name, Kind: kind}, "you", Seed)
		if kind == "host" { // app.acme.com: the investigation is about acme.com
			m.add(Fact{To: Apex(name), Kind: "domain"}, "you", Seed)
		}
		return m, m.Save()
	case err != nil:
		return nil, err
	}
	if err := json.Unmarshal(b, m); err != nil {
		return nil, fmt.Errorf("%s: %w", m.path, err)
	}
	m.Opened = time.Now().UTC()
	for _, a := range m.Assets {
		m.idx[a.Name] = a
	}
	m.reopen()
	return m, nil
}

// reopen: sources that change every day are asked again after a week.
func (m *Map) reopen() {
	for _, l := range m.Leads {
		if (l.Do == "certs" || l.Do == "subdomains") && l.Step > 0 && l.Step <= len(m.Steps) && time.Since(m.Steps[l.Step-1].Time) > stale {
			l.Why, l.State, l.Step = "last asked "+m.Steps[l.Step-1].Time.Format("2006-01-02")+": a new asset is one nobody has tested yet", "open", 0
		}
	}
}

// Save takes in what another osm saved meanwhile, then writes the map, its markdown and the files for other programs, each at once or not at all.
func (m *Map) Save() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := os.MkdirAll(m.Dir(), 0o700); err != nil {
		return err
	}
	free, err := m.lock()
	if err != nil {
		return err
	}
	defer free()
	if err := m.catchUp(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(m, "", " ")
	if err != nil {
		return err
	}
	all := map[string][]byte{m.path: b, strings.TrimSuffix(m.path, ".json") + ".md": []byte(m.markdown())}
	for n, text := range m.files() {
		p := filepath.Join(m.Dir(), n)
		if _, err := os.Stat(p); text != "" || err == nil {
			all[p] = []byte(text)
		}
	}
	for p, b := range all {
		if err := os.WriteFile(p+".tmp", b, 0o600); err != nil {
			return err
		}
		if err := os.Rename(p+".tmp", p); err != nil {
			return err
		}
	}
	m.disk, err = os.Stat(m.path)
	return err
}

// File is where the map is saved.
func (m *Map) File() string { return m.path }

// SetScope: lookups run side by side, and each sets it.
func (m *Map) SetScope(in func(target string) bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.InScope = in
}

// Dir is the folder with its results as files: CSV tables, lists and the reports.
func (m *Map) Dir() string { return strings.TrimSuffix(m.path, ".json") }

// Shots is the folder with the screenshots of its hosts.
func (m *Map) Shots() string { return strings.TrimSuffix(m.path, ".json") + "-shots" }

// Get returns a copy of an asset.
func (m *Map) Get(name string) (Asset, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if a := m.idx[name]; a != nil {
		return *a, true
	}
	return Asset{}, false
}

// Mine: the user says that this domain or address is the target's.
func (m *Map) Mine(name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if n, kind := Normal(name); kind != "" {
		if a, _ := m.add(Fact{To: n, Kind: kind}, "you", Seed); a != nil && a.Own != Seed {
			m.own(a, Yes, "you named it")
			a.Own = Seed
		}
	}
}

// Known: the domain is in the map and nobody showed that it is somebody else's.
func (m *Map) Known(name string) bool {
	a, ok := m.Get(name)
	return ok && a.Own != No
}

// Linked: what the links from (or to, with back) name with relation rel hold.
func (m *Map) Linked(name, rel string, back bool) (out []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.linked(name, rel, back)
}

func (m *Map) linked(name, rel string, back bool) (out []string) {
	for _, l := range m.Links {
		if l.Rel != rel {
			continue
		}
		if !back && l.From == name {
			out = append(out, l.To)
		} else if back && l.To == name {
			out = append(out, l.From)
		}
	}
	return out
}

// Tenanted: confirmed domains with their tenant.
func (m *Map) Tenanted() (out [][2]string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, l := range m.Links {
		if l.Rel == "tenant" && m.ours(l.From) {
			out = append(out, [2]string{l.From, l.To})
		}
	}
	return out
}

// Ours: name is the target's: confirmed itself, or under a confirmed domain.
func (m *Map) Ours(name string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ours(name)
}

func (m *Map) ours(name string) bool {
	if a := m.idx[name]; a != nil && a.Kind != "host" {
		return a.Own == Seed || a.Own == Yes
	} else if a != nil && a.Own == No {
		return false
	}
	if strings.Contains(name, ".") && Apex(name) != name {
		return m.ours(Apex(name))
	}
	return false
}

// add takes one fact in and says whether its asset is new. mu is held (or nobody else has m yet).
func (m *Map) add(f Fact, source, own string) (*Asset, bool) {
	a := m.idx[f.To]
	fresh := a == nil
	if fresh {
		if f.Kind == "host" {
			n := 0
			for _, x := range m.Assets {
				if x.Kind == "host" && strings.HasSuffix(x.Name, "."+Apex(f.To)) {
					n++
				}
			}
			if n >= maxHosts {
				return nil, false
			}
		}
		a = &Asset{Kind: f.Kind, Name: f.To, Own: own, Seen: time.Now().UTC()}
		m.Assets, m.idx[f.To] = append(m.Assets, a), a
		if own == Seed {
			a.Why = "you named it"
			m.follow(a)
		}
	}
	if !slices.Contains(a.Sources, source) {
		a.Sources = append(a.Sources, source)
	}
	if f.Note != "" && !slices.Contains(a.Notes, f.Note) && len(a.Notes) < 12 {
		a.Notes = append(a.Notes, f.Note)
	}
	return a, fresh
}

// Record takes in what a call gave: its step, its facts, and what follows from them. fresh: the assets nobody knew.
func (m *Map) Record(tool, input, source, status, out string, facts []Fact) (step int, fresh []Asset) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r := []rune(out); len(r) > maxOut {
		out = string(r[:maxOut])
	}
	step = len(m.Steps) + 1
	m.Steps = append(m.Steps, Step{step, time.Now().UTC(), tool, input, status, out})
	var touched, news []*Asset
	for _, f := range facts {
		if f.To == "" || f.Kind == "" {
			continue
		}
		a, isNew := m.add(f, source, Maybe)
		if a == nil {
			continue
		}
		if isNew {
			news = append(news, a)
		}
		if f.From != "" && f.From != f.To && !slices.ContainsFunc(m.Links, func(l Link) bool { return l.From == f.From && l.Rel == f.Rel && l.To == f.To }) {
			m.Links = append(m.Links, Link{f.From, f.Rel, f.To, step})
		}
		if !slices.Contains(touched, a) {
			touched = append(touched, a)
		}
	}
	for _, a := range touched {
		m.relate(a)
	}
	m.hostLeads(news)
	for _, a := range news {
		fresh = append(fresh, *a)
	}
	return step, fresh
}

// Earlier: the last answer to the same question, if it is from today.
func (m *Map) Earlier(tool, input string) (Step, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := len(m.Steps) - 1; i >= 0; i-- {
		if s := m.Steps[i]; s.Tool == tool && s.Input == input && s.Status != "failed" {
			return s, time.Since(s.Time) < 24*time.Hour
		}
	}
	return Step{}, false
}

// Mark and Since: the leads opened between two moments, for the model.
func (m *Map) Mark() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.Leads)
}

func (m *Map) Since(mark int) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return opens(slices.DeleteFunc(slices.Clone(m.Leads[mark:]), func(l *Lead) bool { return l.State != "open" }))
}

// Holds: an address is in a range of the target's.
func (m *Map) Holds(ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.ContainsFunc(m.Assets, func(r *Asset) bool {
		p, err := netip.ParsePrefix(r.Name)
		return r.Kind == "range" && m.ours(r.Name) && err == nil && p.Contains(a)
	})
}

// againstRE: lines that name the target only to say what doesn't hold, or what nobody knows.
var againstRE = regexp.MustCompile(`(?m)^.*(not the tenant of|same as any name under|answer like a made-up name|[Nn]ot asked|ot touched).*$`)

// about: quote stands in the part of the step's answer that is on name. An answer on many names has a part for each: a
// line and the indented ones under it.
func about(s Step, name, quote string) bool {
	flat := func(s string) string { return strings.Join(strings.Fields(s), " ") }
	parts := []string{s.Out}
	if f := strings.Fields(s.Input); len(f) != 2 || f[1] != name { // else all of it is
		parts = nil
		for _, l := range strings.Split(s.Out, "\n") {
			if n := len(parts); n > 0 && strings.HasPrefix(l, " ") {
				parts[n-1] += "\n" + l
			} else {
				parts = append(parts, l)
			}
		}
		parts = slices.DeleteFunc(parts, func(p string) bool { return !strings.Contains(p, name) })
	}
	return slices.ContainsFunc(parts, func(p string) bool { return strings.Contains(flat(p), flat(quote)) })
}

// lineOn: what an answer about many names says on this one: the line that starts with it, else the first line.
func lineOn(about, text string) string {
	ls := strings.Split(text, "\n")
	i := slices.IndexFunc(ls, func(l string) bool { return strings.HasPrefix(l, about+": ") })
	r := []rune(ls[max(i, 0)])
	if len(r) > 150 {
		return string(r[:150]) + "…"
	}
	return string(r)
}

// Close ends the open leads that say to do this about that. result: the answer.
func (m *Map) Close(do, about, status, result string, step int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	state := map[string]string{"ok": "done", "empty": "empty", "failed": "failed"}[status]
	for _, l := range m.Leads {
		if l.Do != do || l.State != "open" && l.State != "failed" {
			continue
		}
		left := slices.DeleteFunc(strings.Fields(l.About), func(w string) bool { return slices.Contains(strings.Fields(about), w) })
		if l.About != about && len(left) > 0 {
			if state != "failed" && len(left) < len(strings.Fields(l.About)) { // a list of hosts, some of them done
				l.About = strings.Join(left, " ")
			}
			continue
		}
		l.State, l.Result, l.Step = state, lineOn(l.About, result), step
	}
}

// lead opens a lead once: the same thing to do about the same asset is never asked twice.
func (m *Map) lead(l Lead) *Lead {
	for _, x := range m.Leads {
		if x.Do == l.Do && x.About == l.About && (l.Do != "judge" && l.Do != "cve" || x.Why == l.Why) {
			return x
		}
	}
	l.ID, l.State, l.Score = len(m.Leads)+1, "open", max(0, min(100, l.Score))
	if l.By == "" {
		l.By = "rule"
	}
	for _, s := range m.Steps { // asked before it was known whose it is
		if s.Tool == "recon_lookup" && s.Input == l.Do+" "+l.About && s.Status != "failed" {
			l.State, l.Step = map[string]string{"ok": "done", "empty": "empty"}[s.Status], s.ID
		}
	}
	m.Leads = append(m.Leads, &l)
	return &l
}

// Suppose notes a hypothesis of the agent's.
func (m *Map) Suppose(claim, about string) (*Lead, error) {
	claim = strings.Join(strings.Fields(claim), " ")
	if len(claim) < 8 {
		return nil, errors.New("say what you suppose, in a sentence")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lead(Lead{Do: "judge", About: about, Why: claim, Score: 60, Guess: true, By: "agent"}), nil
}

// Judge ends lead id. verdict yes needs proof: a quote that stands in a recorded output and that the agent didn't type.
func (m *Map) Judge(id int, verdict, proof, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if id < 1 || id > len(m.Leads) {
		return fmt.Errorf("no lead #%d", id)
	}
	l := m.Leads[id-1]
	switch verdict {
	case "yes":
		if !l.Guess {
			return fmt.Errorf("#%d is something to do, not a claim: do it, or end it with verdict drop and a reason", id)
		}
		step, err := m.proof(proof, l.About)
		if err != nil {
			return err
		}
		if a := m.idx[l.About]; a != nil && l.Do == "judge" && strings.HasPrefix(l.Why, whose) {
			if err := m.ties(a, proof, step); err != nil {
				return err
			}
		} else if a != nil && !about(m.Steps[step-1], a.Name, proof) {
			return fmt.Errorf("step %d says that, but not about %s: quote the part of an answer that names it", step, a.Name)
		}
		l.State, l.Proof, l.Step = "yes", proof, step
	case "no", "drop", "done":
		if strings.TrimSpace(reason) == "" {
			return errors.New("give a reason: what it showed, or why it isn't worth it")
		}
		l.State = map[string]string{"no": "no", "drop": "dropped", "done": "done"}[verdict]
	default:
		return errors.New("verdict is yes, no, done or drop")
	}
	l.Result = reason
	if a := m.idx[l.About]; a != nil && l.Do == "judge" && strings.HasPrefix(l.Why, whose) {
		switch verdict {
		case "yes":
			m.own(a, Yes, fmt.Sprintf("step %d: %s", l.Step, l.Proof))
		case "no":
			a.Own, a.Why = No, reason
		}
	}
	return nil
}

// ties: the quote connects a to something of theirs. That it is real isn't enough: the model likes to quote the very
// sign that raised the question, or a line that only names the stranger.
func (m *Map) ties(a *Asset, quote string, step int) error {
	if about, ok := strings.CutPrefix(m.Steps[step-1].Input, "certs "); ok && strings.Contains(about, ".") {
		return errors.New("a shared certificate is why this is asked, not the answer: hosters and agencies share them with customers. Look at tenant, dns (whose network, mail and name servers), or where its site redirects")
	}
	s := m.Steps[step-1]
	s.Out = againstRE.ReplaceAllString(s.Out, "")
	if !about(s, a.Name, quote) {
		return fmt.Errorf("that part of the answer isn't about %s, or it says that something doesn't fit: quote what connects %s with something known to be theirs", a.Name, a.Name)
	}
	rest := strings.ToLower(quote)
	for _, x := range append([]*Asset{a}, m.Assets...) { // another unclear one with a like name proves nothing either
		if (x.Kind == "domain" || x.Kind == "host") && !m.ours(x.Name) && Apex(x.Name) != m.Target {
			rest = strings.ReplaceAll(rest, x.Name, " ")
		}
	}
	if Alike(rest, m.Target) {
		return nil
	}
	for _, x := range m.Assets {
		if x != a && x.Kind != "ip" && m.ours(x.Name) && Apex(x.Name) != a.Name && strings.Contains(rest, strings.ToLower(x.Name)) {
			return nil
		}
	}
	return fmt.Errorf("that quote names %s, but nothing that is known to be theirs: quote what connects the two. Without such a sign it stays unclear", a.Name)
}

// proof finds the answer that holds the quote, one that says it about name first. An empty answer ("no address") is one.
func (m *Map) proof(quote, name string) (int, error) {
	quote = strings.Join(strings.Fields(quote), " ")
	if len(quote) < 6 {
		return 0, errors.New("yes needs proof: quote the part of an answer that shows it")
	}
	step, failed := 0, 0
	for _, s := range m.Steps {
		if s.Tool == Burp { // what a file of Burp's said is no answer to osm: it can't prove what Burp reports
			continue
		}
		if strings.Contains(strings.Join(strings.Fields(s.Input), " "), quote) { // typed, so an echo of it proves nothing
			return 0, errors.New("that is your own input, not an answer")
		}
		switch {
		case !strings.Contains(strings.Join(strings.Fields(s.Out), " "), quote):
		case s.Status == "failed":
			failed = s.ID
		case step == 0 || !about(m.Steps[step-1], name, quote) && about(s, name, quote):
			step = s.ID
		}
	}
	if step > 0 {
		return step, nil
	}
	if failed > 0 {
		return 0, fmt.Errorf("that is from step %d, which failed: it says nothing about the target. Quote an answer", failed)
	}
	return 0, errors.New("no recorded answer holds that text: copy one piece of an answer, word for word, or look it up first")
}
