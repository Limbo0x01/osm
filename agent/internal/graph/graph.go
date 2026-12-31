// Package graph shows an investigation as a graph in the browser, while it goes on or afterwards. The graph itself is
// kept and laid out by the engine, a program of its own (dashboard/engine). This package starts it, feeds it from the
// file that recon saves, and serves the page. Recon neither needs nor knows it.
package graph

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"osm/internal/lessons"
	"osm/internal/recon"
)

//go:embed web
var web embed.FS

const (
	kindEvents, kindAsk, kindLive, kindMark, kindWish = 1, 3, 4, 5, 6
	kindDone, kindAnswer, kindScene, kindFail         = 0x81, 0x82, 0x83, 0xff

	sceneMagic = 0x0953474f // kSceneMagic in dashboard/engine/src/scene.hpp

	askSize  = 88
	maxFind  = 64 // bytes of text to find may follow
	maxReply = 256 << 20
)

// conn is one connection to the engine. It opens itself again after a loss.
type conn struct {
	path string
	mu   sync.Mutex
	c    net.Conn
}

func (c *conn) call(kind byte, body []byte) (byte, []byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.c == nil {
		k, err := net.Dial("unix", c.path)
		if err != nil {
			return 0, nil, err
		}
		c.c = k
	}
	k, b, err := c.talk(kind, body)
	if err != nil {
		c.c.Close()
		c.c = nil
	}
	return k, b, err
}

func (c *conn) talk(kind byte, body []byte) (byte, []byte, error) {
	c.c.SetDeadline(time.Now().Add(time.Minute))
	h := make([]byte, 8, 8+len(body))
	binary.LittleEndian.PutUint32(h, uint32(len(body)))
	h[4] = kind
	if _, err := c.c.Write(append(h, body...)); err != nil {
		return 0, nil, err
	}
	if _, err := io.ReadFull(c.c, h[:8]); err != nil {
		return 0, nil, err
	}
	n := binary.LittleEndian.Uint32(h)
	if n > maxReply {
		return 0, nil, errors.New("the engine's reply is too long")
	}
	b := make([]byte, n)
	_, err := io.ReadFull(c.c, b)
	return h[4], b, err
}

func (c *conn) open() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.c != nil }

func (c *conn) close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.c != nil {
		c.c.Close()
		c.c = nil
	}
}

func isFile(p string) bool { st, err := os.Stat(p); return err == nil && st.Mode().IsRegular() }

// beside finds a program in osm's own folder, "" if it isn't there.
func beside(name string) string {
	exe, err := os.Executable()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	if p := filepath.Join(filepath.Dir(exe), name); err == nil && isFile(p) {
		return p
	}
	return ""
}

// engine finds osm-graph: beside osm, or in the PATH.
func engine() (string, error) {
	if p := beside("osm-graph"); p != "" {
		return p, nil
	}
	p, err := exec.LookPath("osm-graph")
	if err != nil {
		return "", errors.New("the graph isn't built yet: run agent/setup.sh in a terminal, in the folder you cloned osm into. It may ask for your password")
	}
	return p, nil
}

// speaks: an engine runs on sock. pid is its process if it is of another version, as after an update of osm while an older
// one still has the graph open: what it sends can't be read.
func speaks(sock string) (runs bool, pid int) {
	c := &conn{path: sock}
	defer c.close()
	q := make([]byte, askSize)
	binary.LittleEndian.PutUint64(q[16:], math.Float64bits(1)) // pixels per unit
	binary.LittleEndian.PutUint32(q[64:], 1)
	binary.LittleEndian.PutUint32(q[68:], 1)
	k, b, err := c.call(kindAsk, q)
	if err != nil || k == kindScene && len(b) > 4 && binary.LittleEndian.Uint32(b) == sceneMagic {
		return err == nil, 0
	}
	if u, ok := c.c.(*net.UnixConn); ok {
		if raw, err := u.SyscallConn(); err == nil {
			raw.Control(func(fd uintptr) {
				if p, err := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED); err == nil {
					pid = int(p.Pid)
				}
			})
		}
	}
	return true, pid
}

// start runs an engine on dir, unless one runs there already. One of another version is ended first: it saves the graph,
// and the newest osm goes on with it. stop ends the one that start started.
func start(dir string, test bool) (stop func(), err error) {
	sock := filepath.Join(dir, "sock")
	if runs, old := speaks(sock); runs && old == 0 {
		return func() {}, nil
	} else if runs {
		if exe, _ := os.Readlink(fmt.Sprintf("/proc/%d/exe", old)); !strings.HasPrefix(filepath.Base(exe), "osm-graph") {
			return nil, errors.New("something else answers on " + sock)
		}
		syscall.Kill(old, syscall.SIGTERM)
		for t := time.Now(); syscall.Kill(old, 0) == nil; time.Sleep(20 * time.Millisecond) {
			if time.Since(t) > 20*time.Second {
				return nil, errors.New("an older osm still has this graph open and its engine doesn't end: close that osm")
			}
		}
	}
	p, err := engine()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	var said strings.Builder
	args, wait := []string{"serve", dir, "-"}, 30*time.Second
	if test {
		args, wait = []string{"test", dir, strconv.Itoa(testNodes), "-"}, 3*time.Minute // a slow computer makes it for a while
	}
	cmd := exec.Command(p, args...)
	cmd.Stderr = &said
	alive, err := cmd.StdinPipe() // it ends when this closes, so also when osm is killed
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	over := make(chan struct{})
	go func() { cmd.Wait(); close(over) }()
	stop = func() {
		alive.Close() // it saves the layout and ends
		select {
		case <-over:
		case <-time.After(10 * time.Second):
			cmd.Process.Kill()
		}
	}
	for t := time.Now(); time.Since(t) < wait; time.Sleep(20 * time.Millisecond) {
		if c, err := net.Dial("unix", sock); err == nil {
			c.Close()
			return stop, nil
		}
		select {
		case <-over:
			return nil, fmt.Errorf("the graph engine ended: %s", strings.TrimSpace(said.String()))
		default:
		}
	}
	stop()
	return nil, errors.New("the graph engine does not answer")
}

func newProducer() uint64 {
	id := make([]byte, 8)
	rand.Read(id)
	return binary.LittleEndian.Uint64(id) | 1
}

// Chat is what an osm with a user gives the graph and gets from it. Without one, the graph only shows.
type Chat struct {
	Scope func() (list string, in func(target string) bool) // as it is now; list tells whether it is another one
	Do    func(job, kind, name string)                      // the user wants this done with this node. Its name comes from the target
	// Picked: the user clicked this node in the page, or none.
	Picked func(kind, name string)
	Took   func(target string) // the empty graph took in this target's map: show that one
}

// withScope adds what the scope names to a map that is only shown, never saved: there is something to see before any work.
func withScope(m *recon.Map, list string) {
	have := map[string]bool{}
	for _, a := range m.Assets {
		have[a.Name] = true
	}
	add := func(a *recon.Asset) {
		if !have[a.Name] {
			have[a.Name], m.Assets = true, append(m.Assets, a)
		}
	}
	all := recon.OfScope(list)
	for _, a := range all {
		add(a)
	}
	for _, a := range all { // a host hangs on its domain, whether that is in the scope or not
		if a.Kind == "host" {
			add(&recon.Asset{Kind: "domain", Name: recon.Apex(a.Name), Own: recon.Maybe, Sources: []string{"name"}, Seen: a.Seen})
		}
	}
}

// watch sends what is new in the map's file whenever recon has saved it, and passes the user's wishes on. since: the last visit.
func watch(ctx context.Context, c *conn, file string, since time.Time, chat Chat) {
	producer, seq := newProducer(), uint64(0)
	d := &feed{given: map[string]string{}, file: file, marked: map[string]string{}, found: map[string]string{}}
	var m *recon.Map
	marked, scope := false, ""
	var seen time.Time
	var size int64
	var left [][]byte // not acknowledged yet
	for {
		var in func(string) bool
		if chat.Scope != nil {
			var list string
			if list, in = chat.Scope(); list != scope {
				scope, marked, seen = list, false, time.Time{} // it has nodes of its own: the map is read again
			}
		}
		if st, err := os.Stat(file); err == nil && len(left) == 0 && (!st.ModTime().Equal(seen) || st.Size() != size) {
			var now recon.Map
			if b, err := os.ReadFile(file); err == nil && json.Unmarshal(b, &now) == nil {
				seen, size, m, marked = st.ModTime(), st.Size(), &now, false
				withScope(m, scope)
				for _, f := range d.frames(m) {
					seq++
					left = append(left, f.bytes(producer, seq))
				}
			}
		}
		for len(left) > 0 {
			k, _, err := c.call(kindEvents, left[0])
			if err != nil || k == kindFail {
				break // again soon; a repeat counts once
			}
			left = left[1:] // done; or refused, and sending it again can't help
		}
		if m != nil && len(left) == 0 {
			if !c.open() { // perhaps another engine, which knows none
				d.marked, marked = map[string]string{}, false
			}
			if !marked {
				marked = true
				for _, b := range d.marks(m, since, in) {
					if _, _, err := c.call(kindMark, b); err != nil {
						break // the connection is closed now, so all come again
					}
				}
			}
			if chat.Do != nil {
				if k, b, err := c.call(kindWish, nil); err == nil && k == kindAnswer {
					if w := strings.SplitN(string(b), "\t", 3); len(w) == 3 {
						if w[1] == "security_finding" { // its name is a sentence: the chat gets where it was found
							w[2] = d.found[w[2]]
						}
						chat.Do(w[0], w[1], w[2])
					}
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// remote: nobody sits at a screen here, as on a server. A display that SSH forwards is too slow to count.
func remote() bool {
	return os.Getenv("SSH_CONNECTION") != "" || os.Getenv("SSH_TTY") != "" || os.Getenv("DISPLAY") == ""
}

// Tunnel is the command that makes the page's address work on the user's own computer when osm runs on a server, "" when
// it isn't needed. The page itself stays closed to the network.
func Tunnel(page string) string {
	u, err := url.Parse(page)
	if err != nil || !remote() {
		return ""
	}
	host, port, name := "YOUR-SERVER", "", "USER"
	if f := strings.Fields(os.Getenv("SSH_CONNECTION")); len(f) == 4 { // client, its port, server, its port
		if ip, err := netip.ParseAddr(f[2]); err == nil && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() { // else it is behind another address
			host = f[2]
		}
		if f[3] != "22" {
			port = " -p " + f[3]
		}
	}
	if me, err := user.Current(); err == nil {
		name = me.Username
	}
	return fmt.Sprintf("ssh -N%s -L %s:127.0.0.1:%s %s@%s", port, u.Port(), u.Port(), name, host)
}

// Test is the target whose graph is made up, to see how a computer copes with a large one. It is only in memory.
const Test = "test-your-pc"

var testNodes = 1_000_000 // and five times as many edges

// Graph is an open graph: the engine runs, and what recon finds goes there.
type Graph struct {
	Window bool   // it is open in a window of its own too
	dir    string // of the map, "" for the made-up one, which is no file; and its target, "" for the empty one
	target string
	scope  func() (list string, in func(target string) bool) // the chat's, nil without one
	out    *conn
	picked func(kind, name string)
	took   func(target string)
	close  func()
	mu     sync.Mutex
	pick   string // kind, tab, name of the node the viewer picked last
}

// Close ends it. The engine ends too, unless another osm started it.
func (g *Graph) Close() { g.close() }

// Open opens the graph of target, whose map lies in dir: as a page (Handler), and with window in one of its own too, if
// graph-view lies beside osm and there is a screen. Without a target it is empty, until a map is taken in.
func Open(dir, target string, chat Chat, window bool) (*Graph, error) {
	file, test := recon.Path(dir, target), strings.EqualFold(target, Test)
	if _, err := os.Stat(file); err != nil && !test && target != "" {
		return nil, fmt.Errorf("there is no investigation of %s yet: /recon %s starts one", target, target)
	}
	home := folder(file)
	stop, err := start(home, test)
	if err != nil {
		return nil, err
	}
	g := &Graph{out: &conn{path: filepath.Join(home, "sock")}, picked: chat.Picked, took: chat.Took}
	if !test {
		g.dir, g.target, g.scope = dir, target, chat.Scope
	}
	in := &conn{path: filepath.Join(home, "sock")}
	ctx, cancel := context.WithCancel(context.Background())
	visit := func() {}
	if !test && target != "" {
		seen := filepath.Join(home, "visited") // its time is that of the last visit
		var since time.Time
		if st, err := os.Stat(seen); err == nil {
			since = st.ModTime()
		}
		visit = func() { os.WriteFile(seen, nil, 0o600); os.Chtimes(seen, time.Time{}, time.Now()) }
		visit()
		go watch(ctx, in, file, since, chat)
	}
	kept := make(chan struct{})
	go func() { // another osm may have started the engine, and it ends with that one
		defer close(kept)
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
			if c, err := net.Dial("unix", filepath.Join(home, "sock")); err == nil {
				c.Close()
			} else if s, err := start(home, test); err == nil {
				stop() // ours, if we had one, is gone
				stop = s
			}
		}
	}()
	g.close = func() {
		cancel()
		<-kept  // before stop
		visit() // what came while it was open has been seen
		g.out.close()
		in.close()
		stop()
		if test || target == "" { // unless another osm shows it too
			if runs, _ := speaks(filepath.Join(home, "sock")); !runs {
				os.RemoveAll(home)
			}
		}
	}
	if p := beside("graph-view"); window && p != "" && !remote() {
		w, gone := exec.CommandContext(ctx, p, home), make(chan struct{})
		if w.Start() == nil {
			go func() { w.Wait(); close(gone) }()
			select { // one that can't open ends at once
			case <-gone:
			case <-time.After(700 * time.Millisecond):
				g.Window = true
			}
		}
	}
	return g, nil
}

// Show opens the graph of target and serves its page until ctx ends. ready gets the page's address and whether there is a window.
func Show(ctx context.Context, dir, target string, chat Chat, ready func(page string, window bool)) error {
	g, err := Open(dir, target, chat, true)
	if err != nil {
		return err
	}
	defer g.Close()
	return Serve(ctx, g.Handler(), func(page string) { ready(page, g.Window) })
}

// Serve serves h to this machine's user until ctx ends; ready gets the address. What osm found is nobody else's business, and
// the panel can run commands: the address holds a secret, so other users of this machine and other pages can't ask, a foreign
// host name (DNS rebinding) is refused, and so is what a page of another origin sends.
func Serve(ctx context.Context, h http.Handler, ready func(page string)) error {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	key := make([]byte, 16)
	if _, err := rand.Read(key); err != nil {
		l.Close()
		return err
	}
	addr, path := l.Addr().String(), "/"+hex.EncodeToString(key)+"/"
	mux := http.NewServeMux()
	mux.Handle(path, http.StripPrefix(strings.TrimSuffix(path, "/"), h))
	s := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if o := r.Header.Get("Origin"); r.Host != addr || o != "" && o != "http://"+addr {
			http.Error(w, "wrong host", http.StatusForbidden)
			return
		}
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; style-src 'self' 'unsafe-inline'; img-src data:; frame-src 'self'; frame-ancestors 'self'; base-uri 'none'; form-action 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})}
	over := context.AfterFunc(ctx, func() { s.Close() })
	defer over()
	ready("http://" + addr + path)
	if err := s.Serve(l); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// Handler serves the page and passes its questions on.
func (g *Graph) Handler() http.Handler {
	files, _ := fs.Sub(web, "web")
	mux := http.NewServeMux()
	mux.Handle("GET /", http.FileServerFS(files))
	mux.HandleFunc("POST /scene", func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(io.LimitReader(r.Body, askSize+maxFind+1))
		if err != nil || len(b) < askSize || len(b) > askSize+maxFind {
			http.Error(w, "that is no view", http.StatusBadRequest)
			return
		}
		k, out, err := g.out.call(kindAsk, b)
		if err != nil || k != kindScene {
			http.Error(w, "the engine does not answer", http.StatusBadGateway)
			return
		}
		if kind, name, ok := pickedIn(out); ok {
			g.mu.Lock()
			if now := kind + "\t" + name; now != g.pick {
				if g.pick = now; g.picked != nil {
					g.picked(kind, name)
				}
			}
			g.mu.Unlock()
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Write(out)
	})
	mux.HandleFunc("GET /endpoints", g.endpoints)
	mux.HandleFunc("GET /export", g.export)
	mux.HandleFunc("POST /import", g.takeIn)
	mux.HandleFunc("GET /import", func(w http.ResponseWriter, r *http.Request) { // what the page says about it when it opens
		if g.dir != "" && g.target == "" {
			fmt.Fprint(w, "This graph is empty. Import takes in a map that another osm exported (.json), or what Burp saw (.burp, .xml). Or name a target: /scope, or /recon.")
		}
	})
	return mux
}

// endpoints lists the addresses known on the host of the node that the viewer picked: its name in the first line ("" for
// no host), then a line for each with method, address, status and type, tabs between.
func (g *Graph) endpoints(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	kind, name, _ := strings.Cut(g.pick, "\t")
	g.mu.Unlock()
	switch kind {
	case "url":
		_, name = page(name)
	case "port":
		if i := strings.LastIndex(name, ":"); i > 0 {
			name = name[:i]
		}
	case "subdomain", "domain", "ip":
	default:
		name = ""
	}
	var lines []string
	if m, err := recon.Open(g.dir, g.target); name != "" && g.target != "" && err == nil {
		lines = endpointsOf(m, name)
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprintln(w, line(name, 300))
	for _, l := range lines {
		fmt.Fprintln(w, l)
	}
}

// export gives the map as a file to keep or to give away: for another osm (json), to read (md) or as a table (csv).
// Secrets are masked in each: a file like this is made to leave this machine.
func (g *Graph) export(w http.ResponseWriter, r *http.Request) {
	if g.target == "" {
		http.Error(w, "there is no map to export", http.StatusNotFound)
		return
	}
	file := recon.Path(g.dir, g.target)
	name, kind := strings.TrimSuffix(filepath.Base(file), ".json"), r.URL.Query().Get("as")
	var b []byte
	var err error
	switch kind {
	case "json":
		var m *recon.Map
		if m, err = recon.Open(g.dir, g.target); err == nil {
			b, err = m.Share(lessons.Secrets)
		}
		name += ".osm.json"
	case "md":
		b, err = os.ReadFile(strings.TrimSuffix(file, ".json") + ".md")
		b, name = []byte(lessons.Secrets(string(b))), name+".md"
	case "csv":
		b, err = os.ReadFile(filepath.Join(strings.TrimSuffix(file, ".json"), "hosts.csv"))
		b, name = []byte(lessons.Secrets(string(b))), name+"-hosts.csv"
	default:
		err = errors.New("as: json, md or csv")
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`) // name: only a-z, 0-9, dot and dash (recon.Path)
	w.Write(b)
}

const maxBurp = 2 << 30 // bytes of a file of Burp that are read

// takeIn adds a file the user picked in the page to the map: another osm's export, Burp's project file, or items that
// Burp saved as XML. The
// answer says what came in.
func (g *Graph) takeIn(w http.ResponseWriter, r *http.Request) {
	if g.dir == "" {
		http.Error(w, "the made-up graph takes nothing in", http.StatusNotFound)
		return
	}
	body := bufio.NewReader(r.Body)
	if first, _ := body.Peek(3); string(first) == "\ufeff" { // the mark some editors and exports put in front
		body.Discard(3)
	}
	first, _ := body.Peek(72)
	if g.target == "" {
		g.takeFirst(w, body, first, r.URL.Query())
		return
	}
	m, err := recon.Open(g.dir, g.target)
	var in func(string) bool
	if g.scope != nil {
		_, in = g.scope()
	}
	var said string
	switch {
	case err != nil:
	case isBurp(first):
		said, err = g.takeBurp(m, body, first, in)
	default:
		var b []byte
		if b, err = io.ReadAll(io.LimitReader(body, recon.MaxShare+1)); err == nil {
			said, err = m.Import(b, r.URL.Query().Get("name"))
		}
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	fmt.Fprintln(w, said)
}

func isBurp(first []byte) bool {
	_, project := recon.BurpUsed(first)
	return project || bytes.HasPrefix(bytes.TrimSpace(first), []byte("<"))
}

// takeBurp adds Burp's project file, or items that Burp saved as XML, to m. in: the hosts that come in with their addresses.
func (g *Graph) takeBurp(m *recon.Map, body io.Reader, first []byte, in func(string) bool) (string, error) {
	used, project := recon.BurpUsed(first)
	if !project { // XML: read item by item, such a file has every response in it
		return m.ImportBurp(io.LimitReader(body, maxBurp), in)
	}
	if used > maxBurp {
		return "", errors.New("that project file is too large: in Burp, select the items, right-click, \"Save selected items\", and import that file")
	}
	f, err := os.CreateTemp(g.dir, "burp-*") // its places are read here and there, so it goes to a file of its own for that long
	if err != nil {
		return "", err
	}
	defer f.Close()
	os.Remove(f.Name()) // it holds sessions: gone with the last reader, whatever happens
	var b []byte
	if _, err = io.CopyN(f, body, used); err == nil {
		b, err = syscall.Mmap(int(f.Fd()), 0, int(used), syscall.PROT_READ, syscall.MAP_PRIVATE)
	}
	if err != nil {
		return "", errors.New("that project file breaks off")
	}
	defer syscall.Munmap(b)
	said, err := m.ImportBurpFile(b, in)
	io.Copy(io.Discard, io.LimitReader(body, maxBurp)) // the zeros after it: a browser that still sends takes no answer
	return said, err
}

// zone is what the user is asked about for a host of Burp's: its domain, or the address itself.
func zone(host string) string {
	if _, kind := recon.Normal(host); kind == "host" {
		return recon.Apex(host)
	}
	return host
}

type seenZone struct {
	Name  string
	Items int
}

// zones lists whose hosts a file of Burp holds, the most seen first and what everybody uses last.
func (g *Graph) zones(body io.Reader, first []byte) ([]seenZone, error) {
	dir, err := os.MkdirTemp(g.dir, "burp-*") // for a map nobody keeps
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	m, err := recon.Open(dir, "burp")
	if err != nil {
		return nil, err
	}
	n := map[string]int{}
	if _, err := g.takeBurp(m, body, first, func(host string) bool { n[zone(host)]++; return false }); err != nil {
		return nil, err
	}
	var out []seenZone
	for name, items := range n {
		out = append(out, seenZone{name, items})
	}
	if len(out) == 0 {
		return nil, errors.New("that file names no host with a domain or an address")
	}
	slices.SortFunc(out, func(a, b seenZone) int {
		if x, y := recon.Provider(a.Name), recon.Provider(b.Name); x != y {
			return map[bool]int{true: 1, false: -1}[x]
		}
		return cmp.Or(b.Items-a.Items, strings.Compare(a.Name, b.Name))
	})
	return out[:min(len(out), 100)], nil
}

// takeFirst takes a file into the empty graph. A map becomes the map of the target it is about. A file of Burp doesn't say
// whose hosts are the target's: the answer is a list (409), and the page sends the file again with what the user chose (own).
func (g *Graph) takeFirst(w http.ResponseWriter, body io.Reader, first []byte, q url.Values) {
	var target, said string
	var b []byte
	var m *recon.Map
	var err error
	own, burp := q["own"], isBurp(first)
	switch {
	case burp && len(own) == 0:
		var zs []seenZone
		if zs, err = g.zones(body, first); err == nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			json.NewEncoder(w).Encode(zs)
			return
		}
	case burp:
		target = own[0]
		if slices.ContainsFunc(own, func(o string) bool { n, kind := recon.Normal(o); return n != o || kind != "domain" && kind != "ip" }) {
			err = errors.New("own: domains and addresses")
		}
	default:
		if b, err = io.ReadAll(io.LimitReader(body, recon.MaxShare+1)); err == nil {
			target, err = recon.Of(b)
		}
		if err == nil && strings.EqualFold(target, Test) {
			err = errors.New("that is the name of the made-up graph")
		}
	}
	if err == nil {
		m, err = recon.Open(g.dir, target)
	}
	if err == nil && burp {
		for _, o := range own {
			m.Mine(o)
		}
		said, err = g.takeBurp(m, body, first, func(host string) bool { return slices.Contains(own, zone(host)) })
	} else if err == nil {
		said, err = m.Import(b, q.Get("name"))
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	fmt.Fprintln(w, said)
	if g.took != nil {
		g.took(m.Target)
	}
}

// pickedIn reads from a scene which node its viewer has picked, "" for none; not ok: the scene doesn't say. The places are
// those of SceneHead in dashboard/engine/src/scene.hpp.
func pickedIn(b []byte) (kind, name string, ok bool) {
	const head, spot, line, word = 200, 16, 24, 16
	if len(b) < head {
		return "", "", false
	}
	n := func(at int) int { return int(binary.LittleEndian.Uint32(b[at:])) }
	if n(4) != 0 { // the same as before
		return "", "", false
	}
	if binary.LittleEndian.Uint64(b[64:]) == 0 {
		return "", "", true
	}
	words := head + (n(8)+n(112))*spot + (n(12)+n(16))*line
	text := words + n(20)*word
	if n(20) < 2 || words < head || text > len(b) || text < words {
		return "", "", false
	}
	size := func(i int) int { return n(words+i*word+12) &^ (1 << 31) }
	first, second := size(0), size(1)
	if first < 0 || second < 0 || text+first+second > len(b) {
		return "", "", false
	}
	kind, _, _ = strings.Cut(string(b[text+first:text+first+second]), ",") // "subdomain, active, observed 90%"
	return kind, string(b[text : text+first]), true
}
