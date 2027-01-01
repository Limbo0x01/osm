package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"osm/internal/caido"
	"osm/internal/config"
	"osm/internal/scope"
	"osm/internal/term"
	"osm/internal/tools"
)

var listenRE = regexp.MustCompile(`^(\d{1,3}(\.\d{1,3}){3}|\[[0-9a-fA-F:]+\]):\d{1,5}$`)

const caidoURL = "http://127.0.0.1:8080" // where Caido listens unless told otherwise

// openCaido: the Caido of the config, nil when none is connected. A renewed login goes back into the config file.
func openCaido(cfg *config.Config, path string) *caido.Client {
	if cfg.Caido == nil {
		return nil
	}
	cl, err := caido.New(*cfg.Caido)
	if err != nil {
		return nil
	}
	cl.Saved = func(n caido.Config) { config.Update(path, func(f *config.Config) { f.Caido = &n }) }
	return cl
}

// caido connects osm to the user's Caido, shows how that stands, or takes over a scope from it.
func (c *chat) caido(arg string) {
	f := strings.Fields(arg)
	usage := "usage: /caido · /caido connect [URL] · /caido scope [NAME] · /caido off"
	verb := ""
	if len(f) > 0 {
		verb = f[0]
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	switch {
	case verb == "connect" && len(f) < 3:
		c.caidoConnect(append(f, caidoURL)[1])
	case verb == "off" && len(f) == 1:
		c.save(func(cfg *config.Config) { cfg.Caido = nil })
		c.extra.Caido = nil
		c.tell("The user disconnected Caido")
		c.say(term.Dim, "Caido disconnected; osm's login to it is forgotten")
	case verb != "" && verb != "scope":
		c.say(term.Red, usage)
	case c.extra.Caido == nil:
		c.say(term.Dim, "not connected: start Caido, then /caido connect (or /caido connect URL when it isn't on "+caidoURL+")")
	case verb == "":
		v, project, err := c.extra.Caido.Status(ctx)
		if err != nil {
			c.say(term.Red, err.Error())
			return
		}
		if project == "" {
			c.tell(caido.ErrProject.Error())
			c.say(term.Yellow, fmt.Sprintf("  Caido %s at %s is connected, but no project is open in it, so nothing can be read or recorded yet.\n  Open or create one in Caido; it then works at once", v, c.extra.Caido.URL()))
			return
		}
		c.tell("Caido is connected, with the project " + project + " open. caido_search reads its history")
		c.say(term.Green, fmt.Sprintf("  Caido %s at %s is connected · project: %s\n  The agent can read your in-scope history, and its requests and proofs show up there", v, c.extra.Caido.URL(), project))
		if err := c.extra.Caido.Err(); err != nil {
			c.say(term.Yellow, "  osm stopped recording into it: "+err.Error()+". /caido connect starts it again")
		}
	default:
		c.caidoScope(ctx, strings.Join(f[1:], " "))
	}
}

func (c *chat) caidoConnect(url string) {
	cl, err := caido.New(caido.Config{URL: url})
	if err != nil {
		c.say(term.Red, err.Error())
		return
	}
	if old := c.extra.Caido; old != nil && old.URL() == cl.URL() && old.Err() == nil { // the login is kept: don't ask for another
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_, _, err := old.Status(ctx)
		cancel()
		if err == nil {
			c.say(term.Dim, "already logged in; for another Caido account, /caido off first")
			c.caido("")
			return
		}
	}
	var got *caido.Config
	cl.Saved = func(n caido.Config) { got = &n }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		err = cl.Login(ctx, func(page, code string) {
			c.say(term.Cyan, "Open "+page+"\nand allow osm there. The code it shows must be "+code)
		})
	}()
	c.mu.Lock()
	c.phase, c.step = "waiting for you to allow osm in Caido", 0
	c.mu.Unlock()
	c.wait(cancel, done)
	c.mu.Lock()
	c.phase = ""
	c.mu.Unlock()
	switch {
	case ctx.Err() != nil || errors.Is(err, context.Canceled):
		c.say(term.Dim, "stopped")
		return
	case errors.Is(err, context.DeadlineExceeded):
		c.say(term.Red, "the code has expired: /caido connect gives a new one")
		return
	case err != nil:
		c.say(term.Red, err.Error())
		return
	}
	c.save(func(cfg *config.Config) { cfg.Caido = got })
	c.extra.Caido = openCaido(c.cfg, c.o.CfgPath)
	c.caido("")
}

// caidoScope lists the user's scopes in Caido, or makes one osm's.
func (c *chat) caidoScope(ctx context.Context, name string) {
	ss, err := c.extra.Caido.Scopes(ctx)
	if err != nil {
		c.say(term.Red, err.Error())
		return
	}
	if name == "" {
		if len(ss) == 0 {
			c.say(term.Dim, "no scopes in Caido's open project")
		}
		for _, s := range ss {
			c.say(term.Plain, "  "+s.Name+": "+strings.Join(s.Allowlist, ", ")+map[bool]string{true: "  not " + strings.Join(s.Denylist, ", "), false: ""}[len(s.Denylist) > 0])
		}
		return
	}
	i := slices.IndexFunc(ss, func(s caido.Scope) bool { return strings.EqualFold(s.Name, name) })
	if i < 0 {
		c.say(term.Red, "Caido has no scope "+name+": /caido scope lists them")
		return
	}
	list, err := scopeList(ss[i])
	if err != nil {
		c.say(term.Red, err.Error()+". Set the scope by hand: /scope")
		return
	}
	c.setScope(list)
}

// scopeList writes a Caido scope as osm's. An entry osm can't express is an error, never a guess: a wrong one would let
// osm out of the program's scope.
func scopeList(s caido.Scope) (string, error) {
	var l []string
	for i, set := range [][]string{s.Allowlist, s.Denylist} {
		for _, e := range set {
			if _, err := scope.Parse(e); err != nil || strings.Contains(e, ",") || strings.HasPrefix(e, "!") {
				return "", fmt.Errorf("osm can't take over %q from Caido's scope %s", e, s.Name)
			}
			l = append(l, []string{"", "!"}[i]+e)
		}
	}
	sc, err := scope.Parse(strings.Join(l, ","))
	return sc.String(), err
}

const scopeHow = `
to change it, name everything that is in scope, with spaces or commas between; it replaces the list:
  /scope *.acme.com acme.com 10.10.11.0/24 !blog.acme.com
      *.acme.com     every subdomain, but not acme.com itself
      acme.com       only that host
      10.10.11.0/24  a network, or one address
      !blog.acme.com never this one
  /scope file ~/acme/scope.txt     the same from a file: one or more on a line, # starts a comment
  /scope import h1:acme            what a public program publishes (also bugcrowd:, intigriti:, yeswehack: or its address)`

// scopeFrom sets the scope from what was typed, from a program ("import REF"), or from a file: "file PATH", or a path,
// which no target looks like.
func (c *chat) scopeFrom(arg string) {
	word, path, _ := strings.Cut(arg, " ")
	if word == "import" {
		c.scopeImport(strings.TrimSpace(path))
		return
	}
	if path = strings.TrimSpace(path); word != "file" {
		if path = arg; !strings.HasPrefix(arg, "/") && !strings.HasPrefix(arg, "~/") && !strings.HasPrefix(arg, "./") && !strings.HasPrefix(arg, "../") {
			c.setScope(arg)
			return
		}
	}
	if path == "" {
		c.say(term.Red, "usage: /scope file PATH, e.g. /scope file ~/acme/scope.txt")
		return
	}
	if rest, ok := strings.CutPrefix(path, "~/"); ok {
		path = filepath.Join(c.o.Home, rest)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		c.say(term.Red, "the scope is unchanged: "+err.Error())
		return
	}
	var list []string
	for _, l := range strings.Split(strings.TrimPrefix(string(b), "\ufeff"), "\n") {
		l, _, _ = strings.Cut(l, "#")
		list = append(list, l)
	}
	c.setScope(strings.Join(list, " "))
}

// setScope checks, saves and applies a scope.
func (c *chat) setScope(list string) {
	sc, err := scope.Parse(strings.Join(strings.Fields(strings.ReplaceAll(list, ",", " ")), ",")) // people type spaces too
	if err != nil {
		c.say(term.Red, "the scope is unchanged: "+err.Error()+". Write hosts and networks without http://, port or path, e.g. *.acme.com acme.com")
		return
	}
	c.save(func(f *config.Config) { f.Scope = sc.String() })
	if c.eng != nil {
		c.eng.Tools.Scope, c.eng.State.Scope = sc, sc.String()
	}
	c.shareScope()
	c.tell("The user set osm's scope to " + c.cfg.Scope)
	c.say(term.Dim, "scope: "+c.cfg.Scope)
	c.show("")
}

// accountFrom makes an account of the login in a request the user sent while browsing.
func (c *chat) accountFrom(id, name string) {
	if c.extra.Caido == nil {
		c.say(term.Red, "that takes a login from Caido's history: /caido connect first")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	r, err := c.extra.Caido.Get(ctx, strings.TrimPrefix(id, "#"))
	if err != nil {
		c.say(term.Red, err.Error())
		return
	}
	if sc, err := scope.Parse(c.cfg.Scope); err != nil || sc.CheckURL(r.URL()) != nil {
		c.say(term.Red, r.URL()+" is outside the scope "+c.cfg.Scope)
		return
	}
	a := tools.Account{Headers: tools.LoginHeaders(r.Raw), Private: c.cfg.Accounts[name].Private, Renew: c.cfg.Accounts[name].Renew, Scope: c.cfg.Scope}
	if len(a.Headers) == 0 {
		c.say(term.Red, r.Method+" "+r.URL()+" carries no login (no Cookie, Authorization or token header)")
		return
	}
	priv, ok := c.ask("a value only "+name+" may see, e.g. its email (Enter to skip): ", false)
	if !ok {
		return
	}
	c.setAccount(name, addPrivate(a, priv))
}

// rulesNote tells the agent the rules osm can't keep by itself: those in words, and the headers for tools other than curl.
func rulesNote(t config.Target) string {
	note := ""
	if len(t.Notes) > 0 {
		note = "\n\nThe program's rules for this target. Keep to them, and say so if a task would break one:\n- " + strings.Join(t.Notes, "\n- ")
	}
	if len(t.Headers) == 0 {
		return note
	}
	var l []string
	for k, v := range t.Headers {
		l = append(l, k+": "+v)
	}
	slices.Sort(l)
	return note + "\n\nThe program requires these headers on every request. curl and osm's own requests carry them; pass them to any other tool (such as -H): " + strings.Join(l, " | ")
}

// saveDone: an application stays finished in every later session.
func saveDone(path string) func(host, bug string) {
	return func(host, bug string) {
		config.Update(path, func(f *config.Config) {
			if f.Done == nil {
				f.Done = map[string]string{}
			}
			f.Done[host] = bug
		})
	}
}

// saveAbout keeps what an MCP server says it is for, so that later sessions know when to use it.
func saveAbout(path string) func(server, about string) {
	return func(server, about string) {
		config.Update(path, func(f *config.Config) {
			if s, ok := f.MCP[server]; ok && s.About == "" {
				s.About = about
				f.MCP[server] = s
			}
		})
	}
}

// ruleLines: the program's rules, one a line.
func (c *chat) ruleLines() (ls []string) {
	for _, n := range c.cfg.Notes {
		ls = append(ls, "the agent is told: "+n)
	}
	for _, k := range sortedKeys(c.cfg.Headers) {
		ls = append(ls, "every request carries "+k+": "+c.cfg.Headers[k])
	}
	if c.cfg.Rate > 0 {
		ls = append(ls, fmt.Sprintf("at most %d requests a second (for scanners: %d new connections)", c.cfg.Rate, c.cfg.Rate))
	}
	if c.cfg.OneBug {
		ls = append(ls, "testing of an application stops at its first proven bug")
	}
	if c.cfg.Guess {
		ls = append(ls, "osm may ask for usual addresses that nothing links to")
	}
	for _, h := range sortedKeys(c.cfg.Done) {
		ls = append(ls, "finished: "+h+": "+c.cfg.Done[h])
	}
	if cb := c.cfg.Callback; cb.Listen != "" {
		ls = append(ls, "for SSRF proofs osm listens on "+cb.Listen+" (only while one runs), and targets call "+cmp.Or(cb.URL, "http://"+cb.Listen))
	}
	return ls
}

// rules shows or sets what a program asks of every request: a header that says who is testing, and a rate.
func (c *chat) rules(arg string) {
	verb, rest, _ := strings.Cut(arg, " ")
	rest = strings.TrimSpace(rest)
	switch verb {
	case "":
	case "header":
		k, v, ok := strings.Cut(rest, ":")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if err := tools.CheckHeader(k, v); !ok || err != nil {
			c.say(term.Red, "usage: /rules header X-Bug-Bounty: your-name")
			return
		}
		c.save(func(f *config.Config) {
			if f.Headers == nil {
				f.Headers = map[string]string{}
			}
			f.Headers[k] = v
		})
	case "note":
		if rest == "" {
			c.say(term.Red, "usage: /rules note TEXT, e.g. /rules note no automated scanning of the checkout")
			return
		}
		rest = strings.Join(strings.Fields(rest), " ")
		c.save(func(f *config.Config) { f.Notes = append(f.Notes, rest) })
		c.tell("The user added a rule of the program: " + rest)
	case "rate":
		n, err := strconv.Atoi(rest)
		if err != nil || n < 0 || n > 1000 {
			c.say(term.Red, "usage: /rules rate N (requests a second, 0 for no limit)")
			return
		}
		c.save(func(f *config.Config) { f.Rate = n })
	case "callback":
		f := strings.Fields(rest)
		if len(f) == 0 || len(f) > 2 || !listenRE.MatchString(f[0]) || len(f) == 2 && !urlRE.MatchString(f[1]) {
			c.say(term.Red, "usage: /rules callback IP:PORT [URL]. IP:PORT is where osm listens while it proves an SSRF; URL is how the target reaches it, when a tunnel is in between")
			return
		}
		cb := tools.Callback{Listen: f[0]}
		if len(f) == 2 {
			cb.URL = f[1]
		}
		c.save(func(f *config.Config) { f.Callback = cb })
	case "onebug":
		c.save(func(f *config.Config) { f.OneBug = true })
	case "guess":
		if rest != "" && rest != "off" {
			c.say(term.Red, "usage: /rules guess [off]")
			return
		}
		c.save(func(f *config.Config) { f.Guess = rest == "" })
	case "done": // found by hand
		host, bug, _ := strings.Cut(rest, " ")
		if host == "" || strings.Contains(host, "/") {
			c.say(term.Red, "usage: /rules done HOST BUG, e.g. /rules done shop.test IDOR in orders")
			return
		}
		c.save(func(f *config.Config) { f.OneBug = true })
		saveDone(c.o.CfgPath)(strings.ToLower(host), cmp.Or(bug, "found by hand"))
	case "clear":
		c.save(func(f *config.Config) {
			f.Headers, f.Rate, f.Callback, f.OneBug, f.Guess, f.Done, f.Notes = nil, 0, tools.Callback{}, false, false, nil, nil
		})
	default:
		c.say(term.Red, "usage: /rules [header NAME: VALUE | rate N | note TEXT | onebug | guess [off] | done HOST BUG | callback IP:PORT [URL] | clear]")
		return
	}
	if f, err := config.Load(c.o.CfgPath); err == nil { // a hunt saves what it found there
		c.cfg.Done = f.Done
	}
	c.useTarget()
	if len(c.cfg.Headers) == 0 && c.cfg.Rate == 0 && !c.cfg.OneBug && !c.cfg.Guess && len(c.cfg.Notes) == 0 && c.cfg.Callback == (tools.Callback{}) {
		c.say(term.Dim, "no program rules. Many programs ask for them: /rules header X-Bug-Bounty: your-name, /rules rate 5")
		return
	}
	for _, l := range c.ruleLines() {
		c.say(term.Plain, "  "+l)
	}
	if len(c.cfg.Headers) > 0 {
		c.say(term.Dim, "  osm and curl add it by themselves; the agent is told to pass it to other tools")
	}
}
