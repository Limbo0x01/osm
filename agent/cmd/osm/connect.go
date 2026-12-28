package main

import (
	"cmp"
	"context"
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"

	"osm/internal/config"
	"osm/internal/term"
)

// field is one line of a form. hint shows while it is empty.
type field struct {
	label, hint string
	line        term.Line
}

func (f *field) text() string { return strings.TrimSpace(f.line.Text()) }

// form shows every field at once, moved through with Tab, ↑/↓ or Enter; Enter on the last one runs check. A problem
// is shown under the fields, which keep their text; one that may be ignored passes when Enter is pressed again with
// nothing changed. false: Esc, or the input ended.
func (c *chat) form(title string, fs []*field, check func() (problem string, ignorable bool)) bool {
	defer c.inMenu(aMenu)()
	at, problem, warned, label := 0, "", "", 0
	for _, f := range fs {
		label = max(label, len(f.label))
	}
	draw := func(status string) {
		w := c.o.Width()
		lines := []string{c.scr.Style(term.Bold, term.Cut("  "+title, w)), ""}
		row, col := 0, 0
		for i, f := range fs {
			mark, st := "  ", term.Dim
			if i == at {
				mark, st = "❯ ", term.Cyan
			}
			head := fmt.Sprintf("  %s%-*s  ", mark, label, f.label)
			v, cur := f.line.View(max(4, w-term.StrWidth(head)))
			if i == at {
				row, col = len(lines), term.StrWidth(head)+cur
			}
			if v == "" {
				v = c.scr.Style(term.Dim, term.Cut(f.hint, w-term.StrWidth(head)))
			} else {
				v = c.scr.Style(term.Plain, v)
			}
			lines = append(lines, c.scr.Style(st, head)+v)
		}
		lines = append(lines, "")
		if status != "" {
			lines = append(lines, c.scr.Style(term.Dim, term.Cut("  "+status, w)))
		} else if problem != "" {
			lines = append(lines, c.scr.Style(term.Red, term.Cut("  "+problem, w)))
			if warned != "" {
				lines = append(lines, c.scr.Style(term.Dim, term.Cut("  Change it, or press Enter again to save it anyway.", w)))
			}
		}
		keys := "Enter to connect · Esc to cancel"
		if len(fs) > 1 {
			keys = "Enter for the next line, then to connect · Tab or ↑/↓ to move · Esc to cancel"
		}
		c.scr.BottomAt(append(lines, c.scr.Style(term.Dim, term.Cut("  "+keys, w))), row, col)
	}
	draw("")
	for k := range c.keys {
		switch k.Code {
		case term.Esc, term.CtrlC:
			return false
		case term.Up:
			at = max(0, at-1)
		case term.Down, term.Tab:
			at = min(len(fs)-1, at+1)
		case term.Enter:
			if at < len(fs)-1 {
				at++
				break
			}
			now := ""
			for _, f := range fs {
				now += f.text() + "\n"
			}
			if now == warned {
				return true
			}
			draw("checking…")
			p, ignorable := check()
			if p == "" {
				return true
			}
			if problem, warned = p, ""; ignorable {
				warned = now
			}
		default:
			fs[at].line.Handle(k)
		}
		draw("")
	}
	return false
}

// connect adds a provider, or changes a saved one's key. It is saved once its server listed its models, or when the
// user insists.
func (c *chat) connect(name string) {
	if name == "" {
		var items []term.Item
		for _, p := range config.Presets {
			d := p.Note
			if have, ok := c.cfg.Provider[p.Name]; ok && (p.KeyEnv == "" || have.Options.APIKey != "") {
				d += "  · connected"
			} else if p.KeyEnv != "" && os.Getenv(p.KeyEnv) != "" {
				d += "  · $" + p.KeyEnv + " is set"
			}
			items = append(items, term.Item{Group: map[bool]string{true: "on this machine", false: "hosted, with your API key"}[p.KeyEnv == ""],
				Label: p.Name, Detail: d, Value: p.Name})
		}
		items = append(items, term.Item{Group: "anything else", Label: "other", Detail: "any OpenAI-compatible server", Value: "other"})
		pick := c.pick(&term.List{Title: "Connect a provider", Note: "Type to filter; \"other\" takes any server not listed.", Items: items})
		if pick == nil {
			return
		}
		name = pick.Value
	}
	pre := config.Preset{}
	if i := slices.IndexFunc(config.Presets, func(p config.Preset) bool { return p.Name == name }); i >= 0 {
		pre = config.Presets[i]
	} else if name != "other" {
		c.say(term.Red, "unknown provider "+name+" (/connect lists them; \"other\" takes any server)")
		return
	}

	saved := c.cfg.Provider[name].Options.APIKey
	id := &field{label: "Name", hint: "what to call it, e.g. lab"}
	addr := &field{label: "Address", hint: "e.g. 127.0.0.1:8090 or https://api.example.com/v1"}
	key := &field{label: "API key", hint: "empty if it needs none; $NAME reads it from your environment", line: term.Line{Mask: true}}
	title, fs := "Connect another server", []*field{id, addr, key}
	switch {
	case pre.KeyEnv != "":
		title, fs = "Connect "+pre.Name+" ("+pre.Note+")", []*field{key}
		key.hint = "paste it here, or leave empty to use $" + pre.KeyEnv
		if saved != "" {
			key.hint = "paste a new one, or leave empty to keep the saved one"
		}
	case pre.Name != "":
		title, fs = "Connect "+pre.Name+" ("+pre.Note+")", []*field{addr}
	}
	id.line.Set(pre.Name)
	addr.line.Set(pre.BaseURL)

	var p config.Provider
	n := 0
	check := func() (string, bool) {
		if id.text() == "" || strings.ContainsAny(id.text(), "/ \t\n") { // the model is saved as provider/model
			return "The name can't be empty or contain / or spaces.", false
		}
		u, ok := address(addr.text())
		if !ok {
			return "That address doesn't work. Example: 127.0.0.1:8090 or https://api.example.com/v1", false
		}
		p = config.Provider{Options: config.Options{BaseURL: u, APIKey: key.text()}}
		if m := envRE.FindStringSubmatch(key.text()); m != nil {
			p.Options.APIKey = "{env:" + m[1] + "}"
		} else if key.text() == "" && pre.KeyEnv != "" {
			p.Options.APIKey = cmp.Or(saved, "{env:"+pre.KeyEnv+"}")
		}
		var err error
		n, err = config.Check(context.Background(), p)
		noList := func(err error) bool { return err != nil && strings.HasPrefix(err.Error(), "no model list") }
		if pre.Name == "" && noList(err) && !strings.HasSuffix(u, "/v1") { // most servers keep their API under /v1
			with := p
			with.Options.BaseURL += "/v1"
			if m, e := config.Check(context.Background(), with); !noList(e) {
				p, n, err = with, m, e
			}
		}
		if err != nil {
			return p.Options.BaseURL + ": " + err.Error() + ".", true
		}
		return "", false
	}
	if pre.Name != "" && pre.KeyEnv == "" { // a local server at its usual address needs no question
		if problem, _ := check(); problem == "" {
			c.addProvider(pre.Name, p.Options, n)
			return
		}
	}
	if !c.form(title, fs, check) {
		c.say(term.Dim, "nothing connected")
		return
	}
	c.addProvider(id.text(), p.Options, n)
}

var envRE = regexp.MustCompile(`^\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?$`)

// address completes what was typed to a base URL: http:// for this machine and private addresses, else https://.
func address(s string) (string, bool) {
	if !strings.Contains(s, "://") {
		host := s
		if u, err := url.Parse("x://" + s); err == nil {
			host = u.Hostname()
		}
		ip := net.ParseIP(host)
		if host == "localhost" || ip != nil && (ip.IsLoopback() || ip.IsPrivate()) {
			s = "http://" + s
		} else {
			s = "https://" + s
		}
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.Hostname() == "" || u.Scheme != "http" && u.Scheme != "https" || strings.ContainsAny(s, " \t\n") {
		return "", false
	}
	return strings.TrimSuffix(s, "/"), true
}

// addProvider saves a provider (its configured models stay) and opens the picker on its models, if it listed any.
func (c *chat) addProvider(name string, o config.Options, models int) {
	c.save(func(f *config.Config) {
		p := f.Provider[name]
		p.Name, p.Options = cmp.Or(p.Name, name), o
		f.Provider[name] = p
	})
	if models == 0 {
		c.say(term.Yellow, "saved "+name+", but it listed no models; /model asks it again")
		return
	}
	c.say(term.Green, fmt.Sprintf("connected %s, models: %d", name, models))
	c.models(name)
}
