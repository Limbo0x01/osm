package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"osm/internal/blackboard"
	"osm/internal/config"
	"osm/internal/evidence"
	"osm/internal/report"
	"osm/internal/term"
	"osm/internal/tools"
)

// accounts lists and edits the user's test accounts. Logins are typed hidden and never shown again.
func (c *chat) accounts(arg string) {
	f := strings.Fields(arg)
	usage := "usage: /accounts · /accounts add NAME · /accounts from ID NAME · /accounts private NAME VALUE · /accounts renew NAME COMMAND · /accounts login NAME · /accounts forget NAME"
	switch {
	case len(f) == 0:
		if len(c.cfg.Accounts) == 0 {
			c.say(term.Dim, "no accounts yet: /accounts add NAME, for two test accounts you own on the target")
		}
		names := make([]string, 0, len(c.cfg.Accounts))
		for n := range c.cfg.Accounts {
			names = append(names, n)
		}
		slices.Sort(names)
		for _, n := range names {
			a := c.cfg.Accounts[n]
			var hs []string
			for h := range a.Headers {
				hs = append(hs, h)
			}
			slices.Sort(hs)
			c.say(term.Plain, fmt.Sprintf("  %-12s %s · %d private values · scope %s", n, strings.Join(hs, ", "), len(a.Private), a.Scope)+map[bool]string{true: " · renews itself"}[a.Renew != "" || a.Login != nil])
		}
	case f[0] == "add" && len(f) == 2:
		line, ok := c.ask("login header of "+f[1]+", e.g. Cookie: sid=... or Authorization: Bearer ...: ", true)
		if !ok {
			return
		}
		k, v, _ := strings.Cut(line, ":")
		priv, ok := c.ask("a value only "+f[1]+" may see, e.g. its email (Enter to skip): ", false)
		if !ok {
			return
		}
		a := tools.Account{Headers: maps.Clone(c.cfg.Accounts[f[1]].Headers), Private: c.cfg.Accounts[f[1]].Private, Renew: c.cfg.Accounts[f[1]].Renew, Login: c.cfg.Accounts[f[1]].Login, Scope: c.cfg.Scope}
		if a.Headers == nil {
			a.Headers = map[string]string{}
		}
		a.Headers[strings.TrimSpace(k)] = strings.TrimSpace(v)
		c.setAccount(f[1], addPrivate(a, priv))
	case f[0] == "private" && len(f) > 2:
		a, ok := c.cfg.Accounts[f[1]]
		if !ok {
			c.say(term.Red, "no account "+f[1])
			return
		}
		c.setAccount(f[1], addPrivate(a, strings.Join(f[2:], " ")))
	case f[0] == "from" && len(f) == 3:
		c.accountFrom(f[1], f[2])
	case f[0] == "renew" && len(f) > 2:
		a, ok := c.cfg.Accounts[f[1]]
		if !ok {
			c.say(term.Red, "no account "+f[1])
			return
		}
		_, a.Renew, _ = strings.Cut(arg, f[1])
		a.Renew = strings.TrimSpace(a.Renew)
		c.setAccount(f[1], a)
		c.say(term.Dim, "When the target asks for a login, osm runs that outside the sandbox, as you. It must print the header, such as Cookie: sid=...")
	case f[0] == "login" && len(f) == 2:
		a, ok := c.cfg.Accounts[f[1]]
		if !ok {
			c.say(term.Red, "no account "+f[1]+": /accounts add "+f[1]+" first")
			return
		}
		l := &tools.Login{}
		ask := func(q string, mask bool, dst *string) bool {
			v, ok := c.ask(q, mask)
			*dst = strings.TrimSpace(v)
			return ok
		}
		if !ask("login address of "+f[1]+", e.g. https://app.acme.test/api/login: ", false, &l.URL) ||
			!ask(`login body with {{user}} and {{pass}} where they go, e.g. {"email":"{{user}}","password":"{{pass}}"}: `, false, &l.Body) ||
			!ask("user name of "+f[1]+": ", false, &l.User) ||
			!ask("password of "+f[1]+" (typed hidden, never shown again): ", true, &l.Pass) ||
			!ask("JSON field holding the new token, e.g. token or data.access_token (Enter if login sets cookies): ", false, &l.Token) {
			return
		}
		a.Login = l
		c.setAccount(f[1], a)
		c.say(term.Dim, "When the target asks for a login, osm logs "+f[1]+" in again by itself, at most every 5 minutes. The password stays in the workspace file and is never shown to the model.")
	case f[0] == "forget" && len(f) == 2:
		if _, ok := c.cfg.Accounts[f[1]]; !ok {
			c.say(term.Red, "no account "+f[1])
			return
		}
		c.save(func(cfg *config.Config) { delete(cfg.Accounts, f[1]) })
		c.extra.Accounts = c.cfg.Accounts
		c.say(term.Green, "forgot "+f[1])
	default:
		c.say(term.Red, usage)
	}
}

func addPrivate(a tools.Account, v string) tools.Account {
	if v = strings.TrimSpace(v); v != "" && !slices.Contains(a.Private, v) {
		a.Private = append(slices.Clone(a.Private), v)
	}
	return a
}

func (c *chat) setAccount(name string, a tools.Account) {
	if err := tools.CheckAccount(name, a); err != nil {
		c.say(term.Red, err.Error())
		return
	}
	c.save(func(cfg *config.Config) {
		if cfg.Accounts == nil {
			cfg.Accounts = map[string]tools.Account{}
		}
		cfg.Accounts[name] = a
	})
	c.extra.Accounts = c.cfg.Accounts
	msg := "saved " + name + ", for scope " + a.Scope
	if len(a.Private) == 0 {
		msg += ". To prove bugs that expose it, add a value only it may see: /accounts private " + name + " VALUE"
	}
	c.say(term.Green, msg)
}

// loadAccounts reads -accounts FILE; accounts without a scope get the run's.
func loadAccounts(path, scope string) (map[string]tools.Account, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var as map[string]tools.Account
	if err := json.Unmarshal(b, &as); err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	if len(as) == 0 {
		return nil, errors.New(path + " holds no accounts")
	}
	for n, a := range as {
		if err := tools.CheckAccount(n, a); err != nil {
			return nil, err
		}
		if a.Scope == "" {
			a.Scope = scope
			as[n] = a
		}
	}
	return as, nil
}

var accessTalk = regexp.MustCompile(`(?i)\b(idor|bola|access|authori[sz]ation|private data)`)

// accessHow: how to hunt for access bugs with the test accounts, for a run and for a chat message about it.
const accessHow = "Look for access-control bugs: an account that can read another account's private data. Start with request_as on the " +
	"start page: osm lists the API addresses in its scripts. If you have crawl, call it once next, as one account: it finds more. Then request every list and every address that takes an id as " +
	"account all, up to 40 addresses in one call, which shows who can read what and proves each leak; for plain numbers use a range such as {1-20}, and " +
	"for other ids those seen in earlier answers. "

func accountNames(as map[string]tools.Account) string {
	names := make([]string, 0, len(as))
	for n := range as {
		names = append(names, n)
	}
	slices.Sort(names)
	return strings.Join(names, ", ")
}

func huntTask(url, desc string, as map[string]tools.Account) string {
	if desc = strings.TrimSpace(desc); desc != "" {
		desc += "\n"
	}
	access := accessHow
	if tools.ProofTalk.MatchString(desc) && !accessTalk.MatchString(desc) { // both don't fit in one run
		access = "Start with request_as on the start page: osm lists the API addresses in its scripts. "
	}
	return fmt.Sprintf("Bug hunt on the web app at %s. You have test accounts on it: %s.\n%s"+access+
		"Several calls fit in one reply. Only what osm proves is a finding. Send every logged-in request with request_as, and use only these "+
		"accounts: no guessed passwords, no new users. The app may have no bug at all. When nothing is left to test, reply "+
		"with a short summary.", url, accountNames(as), desc)
}

// lookTask: a hunt that changes nothing and needs no account. What it finds is a lead: osm has no proof for these kinds.
func lookTask(url, desc string) string {
	if desc = strings.TrimSpace(desc); desc != "" {
		desc += "\n"
	}
	return "Bug hunt on the live web app at " + url + ", for a bug bounty. You only look: GET requests and reading. Nothing is sent, posted, " +
		"logged in to or changed.\n" + desc + "Start with request_as on the start page: osm lists the addresses in its scripts. Then request " +
		"those, and look for what a stranger must not get: other people's data, internal files, keys, debug pages, error details, admin " +
		"functions, and parameters whose value changes what the server does. Send a search or filter parameter a normal value, then the same with ' " +
		"and with \" at its end: a server error for only one of them is a lead, and you stop there. Name every component version that the " +
		"pages and scripts show (Telerik, Sitefinity, Next.js): an old one is a lead to look up, never to exploit. To test an address that takes an id, " +
		"send one that can't exist, such as OSM-NOT-REAL-0, and never guess a real one: 401 or 403 means the login is checked first; \"not " +
		"found\" or an empty answer means the id was looked up for a stranger, which is a lead, unless the scripts show that the id is a long " +
		"secret one. Never open more than two records of anybody's data. Several " +
		"calls fit in one reply. An address that answers normally with public content is no bug, and there may be none. When nothing is left " +
		"to look at, reply with the leads, each with its exact address, the part of the answer that shows it, and why it matters; say " +
		"\"no leads\" if there are none."
}

// writeReport puts what osm proved into dir, for people and for other programs; the first file's path, or "" when nothing was.
func writeReport(dir string, st *blackboard.State) string {
	fs := report.From(st)
	if len(fs) == 0 {
		return ""
	}
	for _, name := range []string{"report.md", "report.sarif"} {
		b, err := report.Write(name, fs, versionString())
		if err == nil {
			err = os.WriteFile(filepath.Join(dir, name), b, 0o600)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "osm: %s: %v\n", name, err)
		}
	}
	return filepath.Join(dir, "report.md")
}

func proven(vs []evidence.Verdict) []evidence.Verdict {
	out := []evidence.Verdict{}
	for _, v := range vs {
		if v.OK {
			out = append(out, v)
		}
	}
	return out
}
