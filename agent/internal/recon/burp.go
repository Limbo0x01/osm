package recon

import (
	"bufio"
	"bytes"
	_ "embed"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Burp is the tool name of the steps that hold what Burp Suite saw: addresses the user browsed, not requests of osm.
const Burp = "burp"

// burpOutside is why a host of Burp's file counts as somebody else's.
const burpOutside = "Burp saw it, and it is not in your scope"

const (
	burpHosts = 2000  // addresses kept of one host, and hosts outside the scope of one file
	burpAll   = 20000 // and of one file
	burpLine  = 300   // characters of one address with its method and status; a longer one is left out
)

// ascii gives Burp's file as text that an XML reader takes: a response saved as it came holds any byte there is, and
// nothing outside plain ASCII is needed of the file.
type ascii struct{ r io.Reader }

func (a ascii) Read(p []byte) (int, error) {
	n, err := a.r.Read(p)
	for i, b := range p[:n] {
		if b < ' ' && b != '\t' && b != '\n' && b != '\r' || b >= 0x7f {
			p[i] = ' '
		}
	}
	return n, err
}

var (
	methodRE = regexp.MustCompile(`^[A-Z]{1,10}$`)
	statusRE = regexp.MustCompile(`^\d{3}$`)
	mimeRE   = regexp.MustCompile(`^[A-Za-z0-9 /+.-]{1,20}$`)
	burpRE   = regexp.MustCompile(`^(?:[A-Z]{1,10} )?https?://\S+(?: \d{3}(?: [A-Za-z0-9 /+.-]{1,20})?)?$`) // a line as ImportBurp writes it
)

// burpIssues are the kinds of issue that Burp's scanner reports: number in hex, name, usual severity, with tabs between. From the data files that Burp
// ships (resources/KnowledgeBase/Issues); PortSwigger publishes the same list.
//
//go:embed burpissues.txt
var burpIssues string

var burpIssue = func() map[uint32][2]string { // name, usual severity
	out := map[uint32][2]string{}
	for _, l := range strings.Split(strings.TrimSpace(burpIssues), "\n") {
		w := strings.Split(l, "\t")
		n, _ := strconv.ParseUint(w[0], 16, 32)
		out[uint32(n)] = [2]string{w[1], w[2]}
	}
	return out
}()

// severities, the least first; what Burp only mentions (Information) opens no lead.
var severities = []string{"Low", "Medium", "High"}

const (
	burpLeads     = 15  // leads opened about one host by one file, the most severe ones
	burpAllLeads  = 300 // and by one file
	burpReports   = "Burp reports: "
	burpNotProven = ". Burp's word, not proven: check it"
)

// reported is one kind of issue that Burp reports about one host.
type reported struct {
	sev   int // place in severities
	conf  string
	paths []string
	more  int
	base  string // https://host
}

// burpIn gathers what one file of Burp holds, item by item, and saves it as steps. Of each item only the method, the
// address without the values of its parameters, the status and the type come in: the requests and responses hold the
// user's sessions, and nothing of them is read into the map. A host comes in with its addresses only if in says it is in
// the scope or the map knows it already; another one comes in as somebody else's, by its name alone. What Burp saw is not work of osm: such a host counts as live, not as tested.
type burpIn struct {
	m                    *Map
	in                   func(string) bool
	seen, live, skipped  map[string]bool
	lines                map[string][]string
	issues               map[string]map[string]*reported // host -> name of the issue
	items, n, long, info int
}

func (m *Map) burpIn(in func(string) bool) *burpIn {
	return &burpIn{m: m, in: in, seen: map[string]bool{}, live: map[string]bool{}, skipped: map[string]bool{}, lines: map[string][]string{}, issues: map[string]map[string]*reported{}}
}

// host gives the host of an address of Burp's if it comes in, and the address; the caller holds the lock of the map.
func (b *burpIn) host(address string) (string, *url.URL) {
	b.items++
	u, err := url.Parse(strings.TrimSpace(address))
	if err != nil || u.Scheme != "http" && u.Scheme != "https" {
		return "", nil
	}
	host, kind := Normal(u.Hostname())
	if kind != "host" && kind != "domain" && kind != "ip" {
		return "", nil
	}
	if a := b.m.idx[host]; !(b.in != nil && b.in(host)) && (a == nil || a.Own == No) {
		b.skipped[host] = true
		return "", nil
	}
	return host, u
}

// issue takes in one thing Burp's scanner reports about address: it will be a lead, a thing to check, never a finding.
// The name is Burp's own for the kind typ, never a word of the file; without a severity, the usual one of the kind counts.
// The caller holds the lock of the map.
func (b *burpIn) issue(address string, typ uint32, severity, confidence string) {
	host, u := b.host(address)
	if host == "" {
		return
	}
	name := burpIssue[typ][0]
	if name == "" {
		return
	}
	if severity == "" {
		severity = burpIssue[typ][1]
	}
	sev := slices.Index(severities, severity)
	if sev < 0 {
		b.info++
		return
	}
	if b.issues[host] == nil {
		b.issues[host] = map[string]*reported{}
	}
	r := b.issues[host][name]
	if r == nil {
		r = &reported{base: u.Scheme + "://" + u.Host}
		b.issues[host][name] = r
	}
	if conf := strings.ToLower(confidence); sev >= r.sev && slices.Contains([]string{"certain", "firm", "tentative"}, conf) {
		r.sev, r.conf = sev, conf
	}
	if path := u.EscapedPath(); slices.Contains(r.paths, path) {
	} else if len(r.paths) < 3 && len(path) <= 80 && path != "" {
		r.paths = append(r.paths, path)
	} else {
		r.more++
	}
}

// add takes one item in; the caller holds the lock of the map.
func (b *burpIn) add(method, address, status, mime string) {
	host, u := b.host(address)
	if host == "" {
		return
	}
	method = strings.TrimSpace(method)
	if !methodRE.MatchString(method) {
		method = ""
	}
	addr := bare(u.String())
	if len(method)+1+len(addr) > burpLine-30 { // too long with the names of its parameters: the page itself is worth keeping
		u.RawQuery = ""
		addr = bare(u.String())
	}
	if addr == "" || b.n >= burpAll || len(b.lines[host]) >= burpHosts {
		return
	}
	line := strings.TrimSpace(method + " " + addr)
	if b.seen[line] {
		return
	}
	b.seen[line] = true
	if len(line) > burpLine-30 { // cut, it would be another address
		b.long++
		return
	}
	if s := strings.TrimSpace(status); statusRE.MatchString(s) {
		line, b.live[host] = line+" "+s, true
		if s := strings.TrimSpace(mime); mimeRE.MatchString(s) {
			line += " " + s
		}
	}
	b.lines[host], b.n = append(b.lines[host], line), b.n+1
}

// save records what was gathered and says what came in.
func (b *burpIn) save() (string, error) {
	m, lines := b.m, b.lines
	m.mu.Lock()
	for host := range lines { // it was outside when an earlier file came in, and the user has widened the scope since
		if a := m.idx[host]; a != nil && a.Own == No && a.Why == burpOutside {
			m.own(a, Maybe, "it is in your scope now")
		}
	}
	for i, host := range sortedKeys(b.skipped) { // shown as somebody else's: dark, and nothing works on it
		if _, kind := Normal(host); i < burpHosts && m.idx[host] == nil {
			if a, _ := m.add(Fact{To: host, Kind: kind}, Burp, No); a != nil {
				a.Why = burpOutside
			}
		}
	}
	leads := 0
	for _, host := range sortedKeys(b.issues) {
		names := sortedKeys(b.issues[host])
		slices.SortStableFunc(names, func(x, y string) int { return b.issues[host][y].sev - b.issues[host][x].sev })
		for i, name := range names {
			r := b.issues[host][name]
			if len(lines[host]) < 3 { // a report of issues alone: the host is known by where they are
				for _, p := range r.paths {
					if l := bare(r.base + p); l != "" && !slices.Contains(lines[host], l) {
						lines[host] = append(lines[host], l)
					}
				}
			}
			if i >= burpLeads || leads >= burpAllLeads || slices.ContainsFunc(m.Leads, func(l *Lead) bool { return l.About == host && strings.HasPrefix(l.Why, burpReports+name+" (") }) {
				continue // the same file a second time, or Burp's XML after its project file
			}
			why := burpReports + name + " (" + severities[r.sev]
			if r.conf != "" {
				why += ", " + r.conf
			}
			why += ")"
			if len(r.paths) > 0 {
				why += " at " + strings.Join(r.paths, ", ")
			}
			if r.more > 0 {
				why += fmt.Sprintf(" and %d more", r.more)
			}
			m.lead(Lead{Do: "judge", About: host, Guess: true, By: Burp, Score: 45 + 15*r.sev, Why: why + burpNotProven})
			leads++
		}
	}
	m.mu.Unlock()
	for _, host := range sortedKeys(lines) {
		_, kind := Normal(host)
		status := "empty"
		if b.live[host] {
			status = "ok"
		}
		slices.Sort(lines[host])
		input, out := "burp "+host, ""
		put := func() { // one step: as many addresses as its output holds whole
			out = strings.TrimSuffix(out, "\n")
			m.mu.Lock()
			have := slices.ContainsFunc(m.Steps, func(s Step) bool { return s.Tool == Burp && s.Input == input && s.Out == out })
			m.mu.Unlock()
			if !have { // the same file a second time
				m.Record(Burp, input, Burp, status, out, []Fact{{To: host, Kind: kind}})
			}
			out = ""
		}
		for _, l := range lines[host] {
			if len(out)+len(l)+1 > maxOut {
				put()
			}
			out += l + "\n"
		}
		put()
	}
	said := fmt.Sprintf("imported from Burp: %d addresses on %d hosts", b.n, len(lines))
	if len(b.skipped) > 0 {
		names := sortedKeys(b.skipped)
		said += fmt.Sprintf("; %d hosts are not in your scope: the graph shows them dark, without their addresses (%s", len(names), strings.Join(names[:min(len(names), 5)], ", "))
		if len(names) > 5 {
			said += ", …"
		}
		said += ")"
	}
	if leads > 0 {
		said += fmt.Sprintf("; %d things Burp reports are open leads to check", leads)
	}
	if b.info > 0 {
		said += fmt.Sprintf("; left out %d things Burp only mentions (severity Information)", b.info)
	}
	if b.long > 0 {
		said += fmt.Sprintf("; left out %d addresses longer than %d characters", b.long, burpLine-30)
	}
	return said, m.Save()
}

// ImportBurp takes in the items that Burp Suite saved as XML (Target or Proxy history, "Save selected items"), or the
// issues it reported as XML, and saves.
// What comes in of an item, and of which hosts: see burpIn. It says what came in.
func (m *Map) ImportBurp(r io.Reader, in func(string) bool) (string, error) {
	type item struct {
		URL    string `xml:"url"`
		Method string `xml:"method"`
		Status string `xml:"status"`
		Mime   string `xml:"mimetype"`
		// of an issue, in the report of issues as XML
		Type       string `xml:"type"`
		Host       string `xml:"host"`
		Path       string `xml:"path"`
		Severity   string `xml:"severity"`
		Confidence string `xml:"confidence"`
	}
	b := m.burpIn(in)
	m.mu.Lock()
	br := bufio.NewReader(r)
	if head, _ := br.Peek(200); bytes.HasPrefix(bytes.TrimSpace(head), []byte("<?xml")) { // Burp's reports say version 1.1, which Go's reader refuses; nothing of the line is needed
		if i := bytes.Index(head, []byte("?>")); i > 0 {
			br.Discard(i + 2)
		}
	}
	d := xml.NewDecoder(ascii{br})
	d.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil } // whatever it says: ascii made it so
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			m.mu.Unlock()
			return "", errors.New("that file is no XML that Burp saved: in Burp, select the items, right-click, \"Save selected items\"")
		}
		el, ok := tok.(xml.StartElement)
		if !ok || el.Name.Local != "item" && el.Name.Local != "issue" {
			continue
		}
		var it item
		if err := d.DecodeElement(&it, &el); err != nil {
			m.mu.Unlock()
			return "", errors.New("that file breaks off in the middle of an item")
		}
		if el.Name.Local == "issue" {
			typ, _ := strconv.ParseUint(strings.TrimSpace(it.Type), 10, 32)
			b.issue(strings.TrimSpace(it.Host)+strings.TrimSpace(it.Path), uint32(typ), strings.TrimSpace(it.Severity), strings.TrimSpace(it.Confidence))
			continue
		}
		b.add(it.Method, it.URL, it.Status, it.Mime)
	}
	m.mu.Unlock()
	if b.items == 0 {
		return "", errors.New("that file holds no items and no issues of Burp: in Burp, select the items, right-click, \"Save selected items\"")
	}
	return b.save()
}

// Reported gives "Burp reports: " and the kind of issue if the lead is one that an import from Burp opened, else "".
func (l *Lead) Reported() string {
	kind, _, ok := strings.Cut(l.Why, " (")
	if l.By != Burp || !ok || !strings.HasPrefix(kind, burpReports) {
		return ""
	}
	return kind
}
