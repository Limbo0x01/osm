package recon

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
)

// The map is the agent's memory of a target: besides what recon found, what was tried on an asset, what a proof tool
// has proven there, and what the agent concluded. A later session reads it instead of asking the target again.

// Note is one thing to remember about an asset. Without Proven it is the agent's own conclusion.
type Note struct {
	About  string    `json:"about"`
	Text   string    `json:"text"`
	Proof  string    `json:"proof,omitempty"`
	Proven bool      `json:"proven,omitempty"`
	Time   time.Time `json:"time"`
}

const maxNotes = 3 // conclusions kept per asset, the newest

var (
	codeRE = regexp.MustCompile(`(?m)^HTTP/[\d.]+ (\d{3})`)
	sentRE = regexp.MustCompile(`^curl .*? -X (\S+ .*)`)
)

// Keep remembers text about an asset.
func (m *Map) Keep(about, text, proof string, proven bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Memory = slices.DeleteFunc(m.Memory, func(n Note) bool { return n.About == about && n.Text == text && n.Proven == proven })
	m.Memory = append(m.Memory, Note{about, text, proof, proven, time.Now().UTC()})
	m.trim()
}

// trim drops the older conclusions. mu is held.
func (m *Map) trim() {
	slices.SortStableFunc(m.Memory, func(a, b Note) int { return a.Time.Compare(b.Time) })
	n := map[string]int{}
	for i := len(m.Memory) - 1; i >= 0; i-- {
		if x := m.Memory[i]; !x.Proven {
			if n[x.About]++; n[x.About] > maxNotes {
				m.Memory = slices.Delete(m.Memory, i, i+1)
			}
		}
	}
}

// Named puts a host of theirs that the user named in the map.
func (m *Map) Named(name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if n, kind := Normal(name); kind == "host" && m.ours(Apex(n)) {
		m.add(Fact{To: n, Kind: kind}, "you", Maybe)
	}
}

// Count: the steps so far, for Touched.
func (m *Map) Count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.Steps)
}

// Touched: their hosts that calls to the target were about, after the first from steps.
func (m *Map) Touched(from int) (out []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.Steps[min(from, len(m.Steps)):] {
		if s.Tool == "recon_lookup" {
			continue
		}
		for _, n := range Names(s.Input) {
			if m.idx[n] != nil && m.ours(n) && !slices.Contains(out, n) {
				out = append(out, n)
			}
		}
	}
	return out
}

func short(s string, most int) string {
	r := []rune(strings.Join(strings.Fields(s), " "))
	if len(r) > most {
		return string(r[:most]) + "…"
	}
	return string(r)
}

// said is a step in a line: what was sent and what came back.
func (s Step) said() string {
	in, out := s.Input, ""
	if x := sentRE.FindStringSubmatch(in); x != nil {
		in = x[1]
	}
	if c := codeRE.FindAllStringSubmatch(s.Out, -1); len(c) > 0 {
		out = c[len(c)-1][1]
	} else {
		first, _, _ := strings.Cut(strings.TrimSpace(s.Out), "\n")
		out = short(first, 80)
	}
	return fmt.Sprintf("%s %s -> %s", s.Tool, short(in, 130), out)
}

// remembered: what is known from work on name, the most telling first. mu is held.
func (m *Map) remembered(name string) string {
	var b strings.Builder
	for _, n := range m.Memory {
		if n.About == name && n.Proven {
			fmt.Fprintf(&b, "\nPROVEN %s: %s", n.Time.Format("2006-01-02"), short(n.Text+". "+n.Proof, 400))
		}
	}
	for i := len(m.Memory) - 1; i >= 0; i-- {
		if n := m.Memory[i]; n.About == name && !n.Proven {
			fmt.Fprintf(&b, "\nyour conclusion of %s, not proof: %s", n.Time.Format("2006-01-02"), n.Text)
		}
	}
	seen, more := []string{}, 0
	for i := len(m.Steps) - 1; i >= 0; i-- {
		s := m.Steps[i]
		if s.Tool == "recon_lookup" || !slices.Contains(Names(s.Input), name) {
			continue
		}
		l := s.said()
		if slices.Contains(seen, l) {
			continue
		}
		if seen = append(seen, l); len(seen) > 12 {
			more++
			continue
		}
		fmt.Fprintf(&b, "\ntried %s, step %d: %s", s.Time.Format("2006-01-02"), s.ID, l)
	}
	if more > 0 {
		fmt.Fprintf(&b, "\nand %d older calls", more)
	}
	var under []string
	for _, n := range m.Memory {
		if n.About != name && strings.HasSuffix(n.About, "."+name) && !slices.Contains(under, n.About) {
			under = append(under, n.About)
		}
	}
	if len(under) > 0 {
		b.WriteString("\nworked on before: " + strings.Join(under[max(0, len(under)-20):], " "))
	}
	return b.String()
}

// Answer gives the whole recorded answer of step id.
func (m *Map) Answer(id int) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if id < 1 || id > len(m.Steps) {
		return fmt.Sprintf("no step %d", id)
	}
	s := m.Steps[id-1]
	return fmt.Sprintf("step %d, %s, %s: %s\n%s", s.ID, s.Time.Format("2006-01-02 15:04"), s.Tool, s.Input, s.Out)
}

// Search finds what holds every word of q: assets, what is remembered, and earlier answers.
func (m *Map) Search(q string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	ws := strings.Fields(strings.ToLower(q))
	hit := func(s string) bool {
		s = strings.ToLower(s)
		return !slices.ContainsFunc(ws, func(w string) bool { return !strings.Contains(s, w) })
	}
	var b strings.Builder
	list := func(title string, most int, ls []string) {
		if len(ls) > 0 {
			fmt.Fprintf(&b, "%s (%d):\n  %s\n", title, len(ls), strings.Join(ls[:min(len(ls), most)], "\n  "))
		}
	}
	var as, ns, ss []string
	for _, a := range m.Assets {
		if l := a.Name + ": " + strings.Join(a.Notes, "; "); hit(l) {
			if a.Own == No {
				l += " (not theirs)"
			}
			as = append(as, short(strings.TrimSuffix(l, ": "), 160))
		}
	}
	for _, n := range m.Memory {
		if hit(n.About + " " + n.Text) {
			ns = append(ns, n.About+map[bool]string{true: ", PROVEN: ", false: ", your conclusion: "}[n.Proven]+short(n.Text, 200))
		}
	}
	for i := len(m.Steps) - 1; i >= 0; i-- {
		if s := m.Steps[i]; hit(s.Input + "\n" + s.Out) {
			ss = append(ss, fmt.Sprintf("step %d: %s", s.ID, s.said()))
		}
	}
	list("Remembered", 10, ns)
	list("Assets", 30, as)
	list("Earlier calls that say it", 8, ss)
	if b.Len() == 0 {
		return "nothing in the map holds " + q
	}
	return strings.TrimSpace(b.String())
}

// lock keeps other osms from saving the same map until the returned function runs.
func (m *Map) lock() (func(), error) {
	f, err := os.OpenFile(filepath.Join(m.Dir(), ".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}

// catchUp takes in what another osm has saved since this one last read or wrote the file. mu is held.
func (m *Map) catchUp() error {
	st, err := os.Stat(m.path)
	if os.IsNotExist(err) || err == nil && m.disk != nil && st.ModTime().Equal(m.disk.ModTime()) && st.Size() == m.disk.Size() {
		return nil
	}
	if err != nil {
		return err
	}
	b, err := os.ReadFile(m.path)
	if err != nil {
		return err
	}
	var o Map
	if err := json.Unmarshal(b, &o); err != nil { // never write over what can't be read
		return fmt.Errorf("%s: %w", m.path, err)
	}
	m.merge(&o)
	return nil
}

// merge adds what o has and m doesn't. The numbers of m's own steps and leads stay: the model has seen them.
func (m *Map) merge(o *Map) {
	type call struct {
		at        int64
		tool, inp string
	}
	mine, ids, news := map[call]int{}, map[int]int{}, map[int]bool{}
	for _, s := range m.Steps {
		mine[call{s.Time.UnixNano(), s.Tool, s.Input}] = s.ID
	}
	for _, s := range o.Steps {
		id, ok := mine[call{s.Time.UnixNano(), s.Tool, s.Input}]
		if !ok {
			id = len(m.Steps) + 1
			news[id] = true
		}
		ids[s.ID] = id
		if s.ID = id; !ok {
			m.Steps = append(m.Steps, s)
		}
	}
	for _, x := range o.Assets {
		a := m.idx[x.Name]
		if a == nil {
			m.Assets, m.idx[x.Name] = append(m.Assets, x), x
			continue
		}
		if a.Own == Maybe && x.Own != Maybe {
			a.Own, a.Why = x.Own, x.Why
		}
		for _, s := range x.Sources {
			if !slices.Contains(a.Sources, s) {
				a.Sources = append(a.Sources, s)
			}
		}
		for _, n := range x.Notes {
			if !slices.Contains(a.Notes, n) {
				a.Notes = append(a.Notes, n)
			}
		}
	}
	links := map[Link]bool{}
	for _, l := range m.Links {
		links[Link{l.From, l.Rel, l.To, 0}] = true
	}
	for _, l := range o.Links {
		if k := (Link{l.From, l.Rel, l.To, 0}); !links[k] {
			links[k], l.Step = true, ids[l.Step]
			m.Links = append(m.Links, l)
		}
	}
	key := func(l *Lead) string {
		if l.Do == "judge" || l.Do == "cve" {
			return l.Do + "\x00" + l.About + "\x00" + l.Why
		}
		return l.Do + "\x00" + l.About
	}
	leads := map[string]*Lead{}
	for _, l := range m.Leads {
		leads[key(l)] = l
	}
	for _, l := range o.Leads {
		l.Step = ids[l.Step]
		if x := leads[key(l)]; x == nil {
			l.ID = len(m.Leads) + 1
			m.Leads = append(m.Leads, l)
		} else if x.State == "open" && l.State != "open" && (l.Do == "judge" || l.Step == 0 || news[l.Step]) { // else: open again since (reopen)
			x.State, x.Result, x.Proof, x.Step = l.State, l.Result, l.Proof, l.Step
		}
	}
	for _, n := range o.Memory {
		if !slices.ContainsFunc(m.Memory, func(x Note) bool { return x.About == n.About && x.Text == n.Text && x.Proven == n.Proven }) {
			m.Memory = append(m.Memory, n)
		}
	}
	for page, says := range o.Code {
		for what, at := range says {
			m.codeSaid(page, what, at)
		}
	}
	m.trim()
}

const codeMost = 2000 // things remembered of one page

func (m *Map) codeSaid(page, what string, at time.Time) {
	if m.Code == nil {
		m.Code = map[string]map[string]time.Time{}
	}
	if m.Code[page] == nil {
		m.Code[page] = map[string]time.Time{}
	}
	if old, ok := m.Code[page][what]; ok && at.Before(old) || !ok && len(m.Code[page]) < codeMost {
		m.Code[page][what] = at
	}
}

// Changed notes what the browser code of a page says and gives what no earlier session saw on that host, and when the
// page last had something new. Nothing on a page that no earlier session opened.
func (m *Map) Changed(page string, says []string) (news []string, since time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	host, _, _ := strings.Cut(page, "/")
	known := map[string]bool{}
	for p, l := range m.Code {
		if h, _, _ := strings.Cut(p, "/"); h != host {
			continue
		}
		for what, at := range l {
			if at.Before(m.Opened) {
				if known[what] = true; p == page && at.After(since) {
					since = at
				}
			}
		}
	}
	now := time.Now().UTC()
	for _, s := range says {
		if s = short(s, 200); !since.IsZero() && !known[s] && !slices.Contains(news, s) {
			news = append(news, s)
		}
		m.codeSaid(page, s, now)
	}
	return news, since
}
