package recon

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"slices"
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

// burpIn gathers what one file of Burp holds, item by item, and saves it as steps. Of each item only the method, the
// address without the values of its parameters, the status and the type come in: the requests and responses hold the
// user's sessions, and nothing of them is read into the map. A host comes in with its addresses only if in says it is in
// the scope or the map knows it already; another one comes in as somebody else's, by its name alone. What Burp saw is not work of osm: such a host counts as live, not as tested.
type burpIn struct {
	m                   *Map
	in                  func(string) bool
	seen, live, skipped map[string]bool
	lines               map[string][]string
	items, n, long      int
}

func (m *Map) burpIn(in func(string) bool) *burpIn {
	return &burpIn{m: m, in: in, seen: map[string]bool{}, live: map[string]bool{}, skipped: map[string]bool{}, lines: map[string][]string{}}
}

// add takes one item in; the caller holds the lock of the map.
func (b *burpIn) add(method, address, status, mime string) {
	b.items++
	u, err := url.Parse(strings.TrimSpace(address))
	if err != nil || u.Scheme != "http" && u.Scheme != "https" {
		return
	}
	host, kind := Normal(u.Hostname())
	if kind != "host" && kind != "domain" && kind != "ip" {
		return
	}
	if a := b.m.idx[host]; !(b.in != nil && b.in(host)) && (a == nil || a.Own == No) {
		b.skipped[host] = true
		return
	}
	addr := bare(u.String())
	if addr == "" || b.n >= burpAll || len(b.lines[host]) >= burpHosts {
		return
	}
	line := addr
	if s := strings.TrimSpace(method); methodRE.MatchString(s) {
		line = s + " " + line
	}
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
	if b.long > 0 {
		said += fmt.Sprintf("; left out %d addresses longer than %d characters", b.long, burpLine-30)
	}
	return said, m.Save()
}

// ImportBurp takes in the items that Burp Suite saved as XML (Target or Proxy history, "Save selected items"), and saves.
// What comes in of an item, and of which hosts: see burpIn. It says what came in.
func (m *Map) ImportBurp(r io.Reader, in func(string) bool) (string, error) {
	type item struct {
		URL    string `xml:"url"`
		Method string `xml:"method"`
		Status string `xml:"status"`
		Mime   string `xml:"mimetype"`
	}
	b := m.burpIn(in)
	m.mu.Lock()
	d := xml.NewDecoder(ascii{r})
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
		if !ok || el.Name.Local != "item" {
			continue
		}
		var it item
		if err := d.DecodeElement(&it, &el); err != nil {
			m.mu.Unlock()
			return "", errors.New("that file breaks off in the middle of an item")
		}
		b.add(it.Method, it.URL, it.Status, it.Mime)
	}
	m.mu.Unlock()
	if b.items == 0 {
		return "", errors.New("that file holds no items of Burp: in Burp, select the items, right-click, \"Save selected items\"")
	}
	return b.save()
}
