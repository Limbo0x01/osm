package tools

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// knowledge: one search over what is written down on this machine: the playbooks with all their files, the CVEs nuclei has
// templates for, the user's own ~/.osm/knowledge, and CVEDeck's database (cvedeck.go). Nothing is indexed: a search reads the files (a second for 250 MB),
// so what the user adds counts at once.

const (
	knowledgeSchema = `{"type": "function", "function": {"name": "knowledge", "description": "Search what is written down here: payloads, bypasses and steps for every kind of bug and CTF category, known CVEs, and the user's own notes. A CVE id gives affected versions, severity and known exploits, a product with its version the CVEs that fit, EDB-1234 an exploit's code. Look here before you trust your memory for a payload, a CVE or what a product's version is open to.", "parameters": {"type": "object", "properties": {"query": {"type": "string", "description": "a few words, a CVE id, or a product and its version"}}, "required": ["query"]}}}`

	passageMax = 3000 // chars of one passage; a longer section is several
	passageCut = 800  // of it, what an answer shows
)

var (
	knowWord = regexp.MustCompile(`[a-z0-9_]+(?:[.-][0-9]+)+|[a-z0-9_]{2,}`) // cve-2021-44228 and 2.4.49 stay whole
	knowID   = regexp.MustCompile(`^(cve-\d{4}-\d{4,}|cwe-\d+|capec-\d+|t\d{4}(\.\d{3})?)$`)
	mermaid  = regexp.MustCompile("(?ms)^```mermaid.*?^```\\s*?\n")
)

// passage: a place in a file. title counts more than the text; hits: how often each query word is in it.
type passage struct {
	file, title string
	off, n      int64
	hits        []float64
	score       float64
}

type search struct {
	words []string
	found []passage
	n     int     // passages looked at
	size  float64 // of all of them
}

func newSearch(query string) *search {
	var s search
	for _, w := range knowWord.FindAllString(strings.ToLower(query), -1) {
		if strings.ContainsAny(w, "0123456789") {
			s.words = append(s.words, w)
		} else {
			s.words = append(s.words, docWords(w)...)
		}
	}
	slices.Sort(s.words)
	s.words = slices.Compact(s.words)
	return &s
}

// times: how often w starts a word of text that isn't much longer: "scop" is in "scopes", "java" not in "javascript".
func times(text []byte, w string) (n float64) {
	word := func(c byte) bool { return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' }
	for i := 0; ; {
		j := bytes.Index(text[i:], []byte(w))
		if j < 0 {
			return n
		}
		start, end := i+j, i+j+len(w)
		i = end
		rest := end
		for rest < len(text) && word(text[rest]) {
			rest++
		}
		digit := w[len(w)-1] <= '9' // 2.4.4 isn't 2.4.49
		if (start == 0 || !word(text[start-1])) && (rest == end || !digit && rest-end <= 3) {
			n++
		}
	}
}

func (s *search) look(file, title string, off int64, text []byte) {
	s.n++
	s.size += float64(len(text))
	low, head := bytes.ToLower(text), []byte(strings.ToLower(title))
	if title == "" {
		head = low[:min(len(low), 160)]
	}
	p, any := passage{file: file, title: title, off: off, n: int64(len(text)), hits: make([]float64, len(s.words))}, false
	for i, w := range s.words {
		p.hits[i] = times(low, w) + 4*times(head, w)
		any = any || p.hits[i] > 0
	}
	if any {
		s.found = append(s.found, p)
	}
}

// markdown looks at a file section by section: title is where it stands, "sql-injection > Blind > MySQL".
func (s *search) markdown(file, name string, b []byte) {
	var heads [7]string
	fence, start, title := false, 0, name
	flush := func(end int) {
		for start < end {
			stop := min(start+passageMax, end)
			if stop < end { // at a line's end
				if i := bytes.LastIndexByte(b[start:stop], '\n'); i > 0 {
					stop = start + i + 1
				}
			}
			if len(bytes.TrimSpace(b[start:stop])) > 40 && !strings.HasSuffix(title, "Table of Contents") {
				s.look(file, title, int64(start), b[start:stop])
			}
			start = stop
		}
	}
	for at := 0; at < len(b); {
		end := len(b)
		if i := bytes.IndexByte(b[at:], '\n'); i >= 0 {
			end = at + i + 1
		}
		l := strings.TrimSpace(string(b[at:end]))
		if strings.HasPrefix(l, "```") {
			fence = !fence
		}
		if deep := len(l) - len(strings.TrimLeft(l, "#")); !fence && deep > 0 && deep < 7 && strings.HasPrefix(l[deep:], " ") {
			flush(at)
			heads[deep] = strings.TrimSpace(l[deep:])
			clear(heads[deep+1:])
			title = name
			for _, h := range heads[2:] { // the first level repeats the name
				if h != "" {
					title += " > " + h
				}
			}
		}
		at = end
	}
	flush(len(b))
}

func (s *search) lines(file string) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	r := bufio.NewReaderSize(f, 1<<20)
	for off := int64(0); ; {
		l, err := r.ReadBytes('\n')
		if len(l) > 2 {
			s.look(file, "", off, l)
		}
		off += int64(len(l))
		if err == io.EOF {
			return nil
		} else if err != nil {
			return err
		}
	}
}

// best ranks by BM25, a passage with more of the words before one with a single word often; one that names the id asked for first.
func (s *search) best(n int) []passage {
	in := make([]float64, len(s.words))
	for _, p := range s.found {
		for i, h := range p.hits {
			if h > 0 {
				in[i]++
			}
		}
	}
	mean := s.size / float64(max(s.n, 1))
	for i := range s.found {
		p := &s.found[i]
		have := 0.0
		for j, h := range p.hits {
			if h == 0 {
				continue
			}
			have++
			p.score += math.Log(1+(float64(s.n)-in[j]+0.5)/(in[j]+0.5)) * h * 2.2 / (h + 1.2*(0.25+0.75*float64(p.n)/mean))
			if knowID.MatchString(s.words[j]) {
				p.score += 100 * min(h, 5)
			}
		}
		p.score *= have / float64(len(s.words))
	}
	slices.SortStableFunc(s.found, func(a, b passage) int { return cmp.Compare(b.score, a.score) })
	var out []passage
	of := map[string]int{}
	for _, p := range s.found {
		if p.title != "" { // a file of one-line records may give them all
			of[p.file]++
		}
		if of[p.file] <= 2 && len(out) < n {
			out = append(out, p)
		}
	}
	return out
}

// read gives a passage's title and the part of it with the query's words.
func (s *search) read(p passage) (string, string) {
	f, err := os.Open(p.file)
	if err != nil {
		return p.title, "(" + cause(err).Error() + ")"
	}
	defer f.Close()
	b := make([]byte, p.n)
	if _, err := f.ReadAt(b, p.off); err != nil && err != io.EOF {
		return p.title, "(" + cause(err).Error() + ")"
	}
	title, text := p.title, strings.ToValidUTF8(string(b), "\uFFFD")
	var j struct {
		ID, Source, Title, Text string
		Info                    struct{ Name, Severity, Description string }
		File                    string `json:"file_path"`
	}
	if title == "" {
		title = filepath.Base(p.file)
		if json.Unmarshal(b, &j) == nil && j.Text+j.Info.Name != "" {
			title = cmp.Or(j.Title, j.Info.Name, j.Source, title)
			if text = j.Text; text == "" {
				text = fmt.Sprintf("%s (%s) %s\nnuclei can check for it: load \"nuclei\", check %s", j.ID, j.Info.Severity, strings.TrimSpace(j.Info.Description), j.ID)
			}
		}
	}
	text = strings.TrimSpace(mermaid.ReplaceAllString(text, ""))
	if h, rest, ok := strings.Cut(text, "\n"); ok && strings.HasPrefix(h, "#") { // the title has it
		text = strings.TrimSpace(rest)
	}
	if utf8.RuneCountInString(text) <= passageCut {
		return title, text
	}
	first, low := len(text), strings.ToLower(text)
	for _, w := range s.words {
		if i := strings.Index(low, w); i >= 0 {
			first = min(first, i)
		}
	}
	if first < passageCut/2 || first >= len(text) {
		first = 0
	} else {
		first = strings.LastIndexByte(text[:first], '\n') + 1
	}
	return title, cut(text[first:], passageCut)
}

func (t *Tools) knowledge(ctx context.Context, query string) Result {
	in := "knowledge " + query
	if r, ok := t.allowed(ctx, "knowledge", in); !ok {
		return r
	}
	s := newSearch(query)
	if len(s.words) == 0 {
		return Result{Input: in, Out: "(give a few words: a kind of bug, a product and its version, a CVE id)"}
	}
	var out, bad, ids []string
	for _, g := range edbRE.FindAllStringSubmatch(query, 2) {
		out = append(out, t.exploit(g[1]))
	}
	if len(out) > 0 {
		return Result{Input: in, Out: t.Box.Limit(strings.Join(out, "\n\n"), 0)}
	}
	for _, w := range s.words {
		if strings.HasPrefix(w, "cve-") && knowID.MatchString(w) && len(ids) < 2 {
			ids = append(ids, strings.ToUpper(w))
		}
	}
	found, err := t.fromDeck(ctx, ids, query)
	if err != nil {
		bad = append(bad, err.Error())
	}
	out = append(out, found...)
	if x := s.exploitsOn(t.Extra.ExploitDB); x != "" && len(ids) == 0 {
		out = append(out, x)
	}
	for _, sk := range append(Skills(t.Extra.Skills), Skills(t.Extra.Lessons)...) {
		bad = append(bad, s.folder(sk.Dir, sk.Name)...)
	}
	if t.Extra.Knowledge != "" {
		bad = append(bad, s.folder(t.Extra.Knowledge, "")...)
	}
	s.lines(filepath.Join(nucleiTemplates(), "cves.json")) // nobody has to have nuclei
	for _, p := range s.best(8) {
		if len(out) > 0 && utf8.RuneCountInString(strings.Join(out, "")) > MaxOut-passageCut-200 {
			break
		}
		title, text := s.read(p)
		out = append(out, "## "+title+"\n"+text)
	}
	if len(out) == 0 {
		out = append(out, "(nothing on that; try fewer or other words)")
	}
	if len(bad) > 0 {
		out = append(out, "(not read: "+cut(strings.Join(bad, "; "), 200)+")")
	}
	return Result{Input: in, Out: t.Box.Limit(strings.Join(out, "\n\n"), 0)}
}

// folder looks through dir's .md, .txt and .jsonl files; links in it are followed. name: what its passages are called.
func (s *search) folder(dir, name string) (bad []string) {
	es, _ := os.ReadDir(dir)
	for _, e := range es {
		top, err := filepath.EvalSymlinks(filepath.Join(dir, e.Name()))
		if err != nil {
			bad = append(bad, e.Name()+": "+cause(err).Error())
			continue
		}
		filepath.WalkDir(top, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			called := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
			if name != "" && called == "SKILL" {
				called = name
			} else if name != "" {
				called = name + " > " + called
			}
			switch strings.ToLower(filepath.Ext(path)) {
			case ".jsonl":
				err = s.lines(path)
			case ".md", ".txt":
				var b []byte
				if b, err = os.ReadFile(path); err == nil {
					s.markdown(path, called, b)
				}
			}
			if err != nil {
				bad = append(bad, filepath.Base(path)+": "+cause(err).Error())
			}
			return nil
		})
	}
	return bad
}

// cve asks cve.org, where every CVE is published, for one: it sends nothing but the id.
func (t *Tools) cve(ctx context.Context, id string) string {
	type part struct {
		Title        string
		Descriptions []struct{ Lang, Value string }
		Affected     []struct {
			Vendor, Product, DefaultStatus string
			Versions                       []struct{ Version, LessThan, LessThanOrEqual, Status string }
		}
		ProblemTypes []struct {
			Descriptions []struct{ CweID, Description string }
		}
		Metrics    []map[string]json.RawMessage
		References []struct {
			URL  string
			Tags []string
		}
	}
	var r struct {
		Meta struct{ State, DatePublished string } `json:"cveMetadata"`
		C    struct {
			CNA part
			ADP []part
		} `json:"containers"`
	}
	b, code, err := t.ask(ctx, "GET", "https://cveawg.mitre.org/api/cve/"+id, "")
	switch {
	case err != nil:
		return "## " + id + "\n(cve.org did not answer: " + cut(err.Error(), 80) + ". What you remember of it is unchecked: say so)"
	case code == 404:
		return "## " + id + "\n(cve.org has no such CVE: the id is wrong or not published. That settles it: search no further, don't guess at other ids, and say so instead of describing it from memory)"
	case code != 200 || json.Unmarshal(b, &r) != nil:
		return fmt.Sprintf("## %s\n(cve.org gave no usable answer: HTTP %d. What you remember of it is unchecked: say so)", id, code)
	}
	if r.Meta.State == "REJECTED" {
		return "## " + id + "\n(cve.org: this CVE was rejected, it is not a bug)"
	}
	c := r.C.CNA
	l := []string{"## " + strings.TrimSpace(id+" "+c.Title), "cve.org's own record, published " + r.Meta.DatePublished[:min(10, len(r.Meta.DatePublished))]}
	for _, d := range c.Descriptions {
		if strings.HasPrefix(d.Lang, "en") {
			l = append(l, cut(d.Value, 700))
			break
		}
	}
	var open []string
	for _, a := range c.Affected {
		var vs []string
		for _, v := range a.Versions {
			from := v.Version
			if v.LessThan != "" {
				from += " to before " + v.LessThan
			} else if v.LessThanOrEqual != "" {
				from += " to " + v.LessThanOrEqual
			}
			if v.Status == "unaffected" {
				from += " (not affected)"
			}
			vs = append(vs, from)
		}
		open = append(open, strings.TrimSpace(a.Vendor+" "+a.Product)+": "+cut(strings.Join(vs, ", "), 300))
	}
	if len(open) > 0 {
		l = append(l, "affected: "+cut(strings.Join(open, "; "), 600))
	}
	var refs []string
	exploit := func(p part) {
		for _, m := range p.Metrics {
			for k, raw := range m {
				var v struct {
					BaseScore                  float64
					BaseSeverity, VectorString string
					Type                       string
					Content                    struct {
						DateAdded string
						Options   []map[string]string
					}
				}
				if json.Unmarshal(raw, &v) != nil {
					continue
				}
				if strings.HasPrefix(k, "cvss") {
					l = append(l, fmt.Sprintf("%.1f %s %s", v.BaseScore, v.BaseSeverity, v.VectorString))
				} else if v.Type == "kev" {
					l = append(l, strings.TrimSpace("exploited in the wild (CISA's list) "+v.Content.DateAdded))
				} else if v.Type == "ssvc" {
					s := "CISA's SSVC:"
					for _, o := range v.Content.Options {
						for k, x := range o {
							s += " " + k + " " + x + ";"
						}
					}
					l = append(l, cut(strings.TrimSuffix(s, ";"), 200))
				}
			}
		}
		for _, x := range p.References {
			if slices.Contains(x.Tags, "exploit") && !slices.Contains(refs, x.URL) {
				refs = append(refs, x.URL)
			}
		}
	}
	exploit(c)
	for _, p := range r.C.ADP {
		exploit(p)
	}
	for _, p := range c.ProblemTypes {
		for _, d := range p.Descriptions {
			if d.CweID != "" {
				l = append(l, d.Description)
			}
		}
	}
	if len(refs) > 0 {
		l = append(l, "exploit: "+strings.Join(refs[:min(3, len(refs))], " "))
	}
	return strings.Join(slices.Compact(l), "\n")
}
