package tools

import (
	"context"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// menu: what one account got at a page. The links that only some accounts get there tell whom an address is for, and apps often check
// it only where they draw the menu.
type menu struct {
	refused     bool
	links, text map[string]bool
}

const (
	maxMenus     = 300 // pages
	maxMenuLinks = 12  // said at once
)

var (
	hrefRE    = regexp.MustCompile(`(?i)<(?:a|area|form)\s[^>]*?\b(?:href|action)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))`)
	tagRE     = regexp.MustCompile(`<[^>]*>`)
	ownPartRE = regexp.MustCompile(`&?[^=&]+=[\w+/=.-]{16,}`)
)

// plainLink: the address as links are compared; "" when it isn't one of host's.
func plainLink(u *url.URL, host string) string {
	if u.Host != host {
		return ""
	}
	c := *u
	c.Fragment, c.RawFragment = "", ""
	c.RawQuery = strings.TrimPrefix(ownPartRE.ReplaceAllStringFunc(c.RawQuery, func(s string) string {
		if _, v, _ := strings.Cut(s, "="); strings.ContainsAny(v, "0123456789") {
			return "" // a token differs for each account and says nothing
		}
		return s
	}), "&")
	if c.Path == "" {
		c.Path = "/"
	}
	return c.String()
}

// said: the pieces of text on a page.
func said(body string) map[string]bool {
	all := map[string]bool{}
	for _, s := range strings.Split(tagRE.ReplaceAllString(body, "\n"), "\n") {
		if s = strings.TrimSpace(s); s != "" {
			all[s] = true
		}
	}
	return all
}

// seeMenus remembers what these accounts got at a page, and remarks on links there that not every account gets.
func (t *Tools) seeMenus(rawURL string, names, outs []string) string {
	page, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	at := plainLink(page, page.Host)
	for j, n := range names {
		m, st := &menu{}, status(outs[j])
		switch {
		case n == anonymous || st == "": // without a login every app shows less
			continue
		case st[0] == '3' || st[0] == '4':
			m.refused = true
		case st[0] != '2' || !strings.Contains(strings.ToLower(outs[j][:min(len(outs[j]), 4096)]), "text/html"):
			continue
		default:
			b := bodyOf(outs[j])
			m.text, m.links = said(b), map[string]bool{}
			for _, x := range hrefRE.FindAllStringSubmatch(b, -1) {
				if u, err := page.Parse(strings.TrimSpace(html.UnescapeString(x[1] + x[2] + x[3]))); err == nil {
					if l := plainLink(u, page.Host); l != "" && l != at {
						m.links[l] = true
					}
				}
			}
		}
		if t.menus == nil {
			t.menus = map[string]map[string]*menu{}
		}
		if t.menus[at] == nil {
			if len(t.menus) >= maxMenus {
				return ""
			}
			t.menus[at] = map[string]*menu{}
		}
		t.menus[at][n] = m
	}
	var b strings.Builder
	for _, n := range t.accountNames() {
		m := t.menus[at][n]
		if m == nil {
			continue
		}
		var only []string
		for l := range m.links {
			if !t.told["menu "+l] && !drasticRE.MatchString(l) && slices.ContainsFunc(t.accountNames(), func(o string) bool { return t.keeps(at, l, o) }) {
				only = append(only, l)
			}
		}
		if len(only) == 0 {
			continue
		}
		slices.Sort(only)
		if t.told == nil {
			t.told = map[string]bool{}
		}
		for _, l := range only {
			t.told["menu "+l] = true
		}
		more := ""
		if len(only) > maxMenuLinks {
			only, more = only[:maxMenuLinks], fmt.Sprintf(" and %d more", len(only)-maxMenuLinks)
		}
		fmt.Fprintf(&b, "\n\n[osm] Not every account gets these links of %s's on %s: %s%s. Request each as all: the server may check who it is only where it shows the link", n, at, strings.Join(only, " "), more)
	}
	return b.String()
}

// keeps: whether the page at doesn't give name this link that others get there, and no other page does either.
func (t *Tools) keeps(at, link, name string) bool {
	m := t.menus[at][name]
	if m == nil || m.links[link] {
		return false
	}
	if up := strings.TrimSuffix(at, "/") + "/"; m.refused && (strings.Count(up, "/") < 4 || !strings.HasPrefix(link, up)) {
		return false // who can't open a page doesn't see its links to public ones
	}
	for _, by := range t.menus {
		if o := by[name]; o != nil && o.links[link] {
			return false
		}
	}
	return true
}

// meantFor: the app itself links this page, or one above it, to name and not to owner. Then name may be staff, whose work is to see
// others' data. A link with a number or name's own name in it is a personal one and says nothing.
func (t *Tools) meantFor(rawURL, name, owner string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	path := strings.TrimSuffix(u.Path, "/") + "/"
	for at, by := range t.menus {
		if by[name] == nil {
			continue
		}
		for l := range by[name].links {
			p, err := url.Parse(l)
			if err != nil || p.Host != u.Host || strings.Trim(p.Path, "/") == "" || strings.ContainsAny(p.Path, "0123456789") || strings.Contains(strings.ToLower(p.Path), strings.ToLower(name)) {
				continue
			}
			if strings.HasPrefix(path, strings.TrimSuffix(p.Path, "/")+"/") && t.keeps(at, l, owner) {
				return true
			}
		}
	}
	return false
}

// startMenus reads the start page as these accounts, once each: what the app links there tells who is meant to see what.
func (t *Tools) startMenus(ctx context.Context, rawURL string, names ...string) (said string) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	start := u.Scheme + "://" + u.Host + "/"
	for _, n := range names {
		a, err := t.login(n, start)
		if err != nil || t.menus[start][n] != nil || t.startAsked[n+" "+start] || t.stopped(start) {
			continue
		}
		if t.startAsked == nil {
			t.startAsked = map[string]bool{}
		}
		t.startAsked[n+" "+start] = true
		if out, code := t.fetch(ctx, a, "GET", start, ""); code == 0 {
			said += t.seeMenus(start, []string{n}, []string{out})
		}
	}
	return said
}

// keptFrom: a remark when an account gets what stands behind a link that the app shows only to another.
func (t *Tools) keptFrom(rawURL string, names, outs []string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	link := plainLink(u, u.Host)
	for j, owner := range names {
		for at, by := range t.menus {
			if by[owner] == nil || !by[owner].links[link] || !strings.HasPrefix(status(outs[j]), "2") {
				continue
			}
			var own []string // what the page says beyond the app's frame
			for s := range said(bodyOf(outs[j])) {
				if !by[owner].text[s] {
					own = append(own, s)
				}
			}
			var in []string
			for k, n := range names {
				if n == anonymous || !strings.HasPrefix(status(outs[k]), "2") || !t.keeps(at, link, n) {
					continue
				}
				theirs, same := said(bodyOf(outs[k])), 0
				for _, s := range own {
					if theirs[s] {
						same++
					}
				}
				if same > 0 && 10*(len(own)-same) <= len(own) { // a list of only their own things is shorter
					in = append(in, n)
				}
			}
			if len(in) > 0 {
				return fmt.Sprintf("STRONG LEAD: %s shows the link to this to %s and not to %s, who can open it all the same. If it isn't meant for them, the server doesn't check it", at, owner, strings.Join(in, ", "))
			}
		}
	}
	return ""
}
