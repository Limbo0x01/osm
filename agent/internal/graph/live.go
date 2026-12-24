package graph

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"osm/internal/recon"
)

// Live tells an open graph what the agent does at this moment: which nodes it works on, its latest calls, and what it
// has proven. It never holds up the agent. Without an open graph, in this osm or another, it says nothing.
type Live struct {
	mu    sync.Mutex
	once  sync.Once
	kick  chan struct{}
	home  string          // the graph's folder
	calls map[int][]asset // that run now
	last  []asset         // of the latest call: it stays the one at work while the model thinks
	news  []string
	shown map[int]int // call -> its line in news, counted from the start of the job
	gone  int         // lines that news has dropped
	n     int
	finds []find
	seq   uint64
}

type asset struct{ kind, name string }

type find struct {
	home, claim, proof string
	on                 asset
	at                 time.Time
}

const maxNews = 8

var (
	urlRE    = regexp.MustCompile(`https?://[^\s'"<>|;)\\]+`)
	answerRE = regexp.MustCompile(`(?m)^HTTP/[\d.]+ (\d{3})`)
)

func folder(file string) string { return strings.TrimSuffix(file, ".json") + ".graph" }

// page is an address without what follows its path: one node per page, and no secrets of a query. "" for what is none.
func page(raw string) (addr, host string) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || strings.ContainsAny(raw, "${}`*") {
		return "", ""
	}
	host = strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	p := u.EscapedPath()
	if p == "" {
		p = "/"
	}
	return u.Scheme + "://" + strings.ToLower(u.Host) + p, host
}

// values are the texts in a call's arguments.
func values(v any) (out []string) {
	switch v := v.(type) {
	case string:
		out = append(out, v)
	case []any:
		for _, x := range v {
			out = append(out, values(x)...)
		}
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			out = append(out, values(v[k])...)
		}
	}
	return out
}

func line(s string, most int) string {
	s, _, _ = strings.Cut(strings.TrimSpace(s), "\n")
	r := []rune(strings.Map(func(r rune) rune {
		if r < ' ' {
			return ' '
		}
		return r
	}, s))
	if len(r) > most {
		return string(r[:most]) + "..."
	}
	return string(r)
}

// about finds the nodes that a call is about, and says the call in a line.
func about(m *recon.Map, tool, args string) (on []asset, text string) {
	var a map[string]any
	json.Unmarshal([]byte(args), &a)
	str := func(k string) string { s, _ := a[k].(string); return s }
	vs := values(a)
	text = strings.Join(vs, " ")
	if u := str("url"); u != "" {
		text = strings.TrimSpace(strings.ToUpper(str("method")) + " " + u)
	} else if c := str("command"); c != "" {
		text = c
	}
	put := func(kind, name string) {
		if x := (asset{kind, name}); kind != "" && len(on) < 12 && !slices.Contains(on, x) {
			on = append(on, x)
		}
	}
	all := strings.Join(vs, "\n")
	for _, u := range urlRE.FindAllString(all, 20) {
		if p, h := page(u); p != "" {
			if _, ok := m.Get(h); ok {
				put("url", p)
			}
		}
	}
	names := recon.Names(all)
	for _, w := range strings.FieldsFunc(all, func(r rune) bool { return strings.ContainsRune(" \t\n,;'\"/()", r) }) {
		if ap, err := netip.ParseAddrPort(w); err == nil {
			w = ap.Addr().String()
		}
		if _, err := netip.ParseAddr(w); err == nil {
			names = append(names, w)
		}
	}
	for _, n := range names {
		if x, ok := m.Get(n); ok && x.Own != recon.No {
			put(kinds[x.Kind], x.Name)
		}
	}
	return on, tool + "  " + line(text, 110)
}

// Begin notes that a call starts. The function it returns notes how it ended, and what it has proven.
func (l *Live) Begin(m *recon.Map, tool, args string) (end func(out string, proven map[string]string)) {
	if m == nil || tool == "load" || tool == "tasks" {
		return func(string, map[string]string) {}
	}
	on, text := about(m, tool, args)
	l.once.Do(func() { l.kick = make(chan struct{}, 1); go l.run() })
	l.mu.Lock()
	if h := folder(m.File()); h != l.home {
		l.home, l.last, l.news, l.gone = h, nil, nil, 0
	}
	if l.calls == nil {
		l.calls, l.shown = map[int][]asset{}, map[int]int{}
	}
	l.n++
	id := l.n
	l.calls[id] = on
	if len(on) > 0 {
		l.last = on
	}
	l.shown[id] = l.gone + len(l.news)
	l.news = append(l.news, text+" ...")
	if d := len(l.news) - maxNews; d > 0 {
		l.news, l.gone = slices.Clone(l.news[d:]), l.gone+d
	}
	home := l.home
	l.mu.Unlock()
	l.wake()
	return func(out string, proven map[string]string) {
		l.mu.Lock()
		delete(l.calls, id)
		at, ok := l.shown[id]
		if i := at - l.gone; ok && i >= 0 && i < len(l.news) && l.home == home {
			said := line(out, 60)
			if s := answerRE.FindStringSubmatch(out); s != nil {
				said = s[1]
			}
			l.news[i] = text + "  -> " + said
		}
		delete(l.shown, id)
		for c, why := range proven {
			f := find{home: home, claim: line(c, 300), proof: line(why, 1000), at: time.Now()}
			if len(on) > 0 {
				f.on = on[len(on)-1] // the host, if there is one
			}
			l.finds = append(l.finds, f)
		}
		l.mu.Unlock()
		l.wake()
	}
}

// Idle: the job is over, nothing is at work.
func (l *Live) Idle() {
	l.mu.Lock()
	l.calls, l.shown, l.last = nil, nil, nil
	l.mu.Unlock()
	l.wake()
}

func (l *Live) wake() {
	if l.kick != nil {
		select {
		case l.kick <- struct{}{}:
		default:
		}
	}
}

// state is what the engine is told: see Picture::live.
func (l *Live) state() (home, said string, finds []find) {
	l.mu.Lock()
	defer l.mu.Unlock()
	on := slices.Clone(l.last)
	for _, c := range l.calls {
		on = append(on, c...)
	}
	slices.SortFunc(on, func(a, b asset) int { return strings.Compare(a.kind+a.name, b.kind+b.name) })
	var b strings.Builder
	for _, x := range slices.Compact(on) {
		fmt.Fprintf(&b, "n\t%s\t%s\n", x.kind, x.name)
	}
	for _, s := range l.news {
		b.WriteString("l\t" + s + "\n")
	}
	for _, f := range l.finds {
		if f.home == l.home {
			finds = append(finds, f)
		}
	}
	return l.home, b.String(), finds
}

// run passes the state on when it changes, and again to a graph that was opened later.
func (l *Live) run() {
	var c *conn
	told := ""
	producer := newProducer()
	for {
		home, said, finds := l.state()
		if c == nil || c.path != filepath.Join(home, "sock") {
			if c != nil {
				c.close()
			}
			c, told = &conn{path: filepath.Join(home, "sock")}, ""
		}
		if len(finds) > 0 {
			l.seq++
			if k, _, err := c.call(kindEvents, findFrame(finds).bytes(producer, l.seq)); err == nil && k != kindFail {
				l.mu.Lock()
				l.finds = slices.DeleteFunc(l.finds, func(f find) bool { return slices.Contains(finds, f) })
				l.mu.Unlock()
			}
		}
		if said != told || !c.open() {
			told = ""
			if _, _, err := c.call(kindLive, []byte(said)); err == nil {
				told = said
			}
		}
		select {
		case <-l.kick:
		case <-time.After(time.Second):
		}
	}
}

func findFrame(finds []find) *frame {
	f := newFrame()
	for _, x := range finds {
		r := record{op: opNode, conf: 100, aType: f.str("security_finding"), a: f.str(x.claim), source: f.str("proof"), scan: f.str("agent"), stamp: uint32(x.at.Unix())}
		f.recs = append(f.recs, r)
		if x.proof != "" {
			p := r
			p.op, p.b, p.rel = opProp, f.str("proof"), f.str(x.proof)
			f.recs = append(f.recs, p)
		}
		if x.on.name != "" {
			r.op, r.aType, r.a, r.bType, r.b, r.rel = opEdge, f.str(x.on.kind), f.str(x.on.name), r.aType, r.a, f.str("AFFECTED_BY")
			f.recs = append(f.recs, r)
		}
	}
	return f
}
