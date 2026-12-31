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

const (
	burpHosts = 2000  // addresses kept of one host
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

// ImportBurp takes in the items that Burp Suite saved as XML (Target or Proxy history, "Save selected items"), and saves.
// Of each item only the method, the address without the values of its parameters, the status and the type come in: the
// requests and responses hold the user's sessions, and nothing of them is read into the map. A host comes in only if in
// says it is in the scope or the map knows it already. What Burp saw is not work of osm: such a host counts as live,
// not as tested. It says what came in.
func (m *Map) ImportBurp(r io.Reader, in func(string) bool) (string, error) {
	type item struct {
		URL    string `xml:"url"`
		Method string `xml:"method"`
		Status string `xml:"status"`
		Mime   string `xml:"mimetype"`
	}
	seen, lines, live, skipped := map[string]bool{}, map[string][]string{}, map[string]bool{}, map[string]bool{}
	items, n, long := 0, 0, 0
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
		items++
		u, err := url.Parse(strings.TrimSpace(it.URL))
		if err != nil || u.Scheme != "http" && u.Scheme != "https" {
			continue
		}
		host, kind := Normal(u.Hostname())
		if kind != "host" && kind != "domain" && kind != "ip" {
			continue
		}
		if a := m.idx[host]; !(in != nil && in(host)) && (a == nil || a.Own == No) {
			skipped[host] = true
			continue
		}
		addr := bare(u.String())
		if addr == "" || n >= burpAll || len(lines[host]) >= burpHosts {
			continue
		}
		line := addr
		if s := strings.TrimSpace(it.Method); methodRE.MatchString(s) {
			line = s + " " + line
		}
		if seen[line] {
			continue
		}
		seen[line] = true
		if len(line) > burpLine-30 { // cut, it would be another address
			long++
			continue
		}
		if s := strings.TrimSpace(it.Status); statusRE.MatchString(s) {
			line, live[host] = line+" "+s, true
			if s := strings.TrimSpace(it.Mime); mimeRE.MatchString(s) {
				line += " " + s
			}
		}
		lines[host], n = append(lines[host], line), n+1
	}
	m.mu.Unlock()
	if items == 0 {
		return "", errors.New("that file holds no items of Burp: in Burp, select the items, right-click, \"Save selected items\"")
	}
	for _, host := range sortedKeys(lines) {
		_, kind := Normal(host)
		status := "empty"
		if live[host] {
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
	said := fmt.Sprintf("imported from Burp: %d addresses on %d hosts", n, len(lines))
	if len(skipped) > 0 {
		names := sortedKeys(skipped)
		said += fmt.Sprintf("; left out %d hosts that are not in your scope (%s", len(names), strings.Join(names[:min(len(names), 5)], ", "))
		if len(names) > 5 {
			said += ", …"
		}
		said += ")"
	}
	if long > 0 {
		said += fmt.Sprintf("; left out %d addresses longer than %d characters", long, burpLine-30)
	}
	return said, m.Save()
}
