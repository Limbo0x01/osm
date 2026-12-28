package tools

import (
	"slices"
	"strings"
	"testing"
)

// The help desk of bench/desk.py: osm names the links that only staff get, and says which of those pages open for customers too.
func TestPagesThatOnlyStaffSeeLinked(t *testing.T) {
	t.Parallel()
	users := `{"a":{"id":1,"name":"alice","email":"a@mail.test","address":"1 Elm"},"b":{"id":2,"name":"bob","email":"b@mail.test","address":"2 Oak"},"d":{"id":3,"name":"dana","email":"d@mail.test","address":"3 Ash"}}`
	for _, mode := range []string{"open", "safe"} {
		base := practice(t, "desk.py", users, mode)
		tl := newTools(t, true)
		tl.Extra = &Extra{Accounts: map[string]Account{}}
		for n, token := range map[string]string{"alice": "a", "bob": "b", "dana": "d"} {
			tl.Extra.Accounts[n] = Account{Headers: map[string]string{"Authorization": "Bearer " + token}}
		}
		ask := func(who, path string) string {
			return call(tl, "request_as", map[string]string{"account": who, "url": base + path}).Out
		}
		if out := ask("alice", "/"); strings.Contains(out, "Not every account") {
			t.Error("one account alone says nothing about others: " + out)
		}
		out := ask("dana", "/")
		for _, p := range []string{"/desk/queue", "/desk/returns", "/desk/customers", "/desk/figures"} {
			if !strings.Contains(out, base+p) {
				t.Errorf("%s isn't named: %s", p, out)
			}
		}
		if strings.Contains(out, base+"/tickets") {
			t.Error("everybody gets this link: " + out)
		}
		if out := ask("all", "/"); strings.Contains(out, "Not every account") {
			t.Error("said twice: " + out)
		}
		var leads []string
		for _, p := range []string{"/help", "/tickets", "/profile", "/desk/queue", "/desk/returns", "/desk/customers", "/desk/figures"} {
			if strings.Contains(ask("all", p), "STRONG LEAD") {
				leads = append(leads, p)
			}
		}
		if want := map[string][]string{"open": {"/desk/queue", "/desk/returns"}}[mode]; !slices.Equal(leads, want) {
			t.Errorf("%s: leads %v, want %v", mode, leads, want)
		}
	}
}

// Staff read customers' data: that is their work. The same page is a proven bug when a customer opens it.
func TestStaffMaySeeWhatTheAppShowsThem(t *testing.T) {
	t.Parallel()
	users := `{"a":{"id":1,"name":"alice","email":"a@mail.test","address":"1 Elm Street"},"b":{"id":2,"name":"bob","email":"b@mail.test","address":"2 Oak Street"},"d":{"id":3,"name":"dana","email":"d@mail.test","address":"3 Ash Street"}}`
	for _, mode := range []string{"open", "safe"} {
		base := practice(t, "desk.py", users, mode)
		fresh := func() *Tools {
			tl := newTools(t, true)
			tl.Extra = &Extra{Accounts: map[string]Account{}}
			for n, token := range map[string]string{"alice": "a", "bob": "b", "dana": "d"} {
				tl.Extra.Accounts[n] = Account{Headers: map[string]string{"Authorization": "Bearer " + token}, Private: []string{map[string]string{"alice": "1 Elm Street", "bob": "2 Oak Street", "dana": "3 Ash Street"}[n]}}
			}
			return tl
		}
		// its first call: osm has seen no menu yet
		if r := call(fresh(), "prove_access", map[string]string{"attacker": "dana", "owner": "alice", "url": base + "/desk/customers?x=1"}); r.Verdict == nil || r.Verdict.OK || !strings.Contains(r.Out, "may work there") {
			t.Errorf("%s: %s", mode, r.Out)
		}
		tl := fresh()
		var proven []string
		for _, p := range []string{"/", "/desk/queue", "/desk/returns", "/desk/customers", "/desk/figures", "/profile"} {
			r := call(tl, "request_as", map[string]string{"account": "all", "url": base + p})
			for _, v := range append(r.Also, r.Verdict) {
				if v != nil && v.OK {
					proven = append(proven, strings.ReplaceAll(v.Claim, base, ""))
				}
			}
		}
		for _, p := range proven {
			if strings.Contains(p, "dana can") || mode == "safe" {
				t.Errorf("%s: %s", mode, p)
			}
		}
		if mode == "open" && !slices.ContainsFunc(proven, func(p string) bool { return strings.HasSuffix(p, "/desk/returns") }) {
			t.Errorf("a customer reads the others' addresses: %v", proven)
		}
	}
}

func TestLinksAreComparedWithoutTokens(t *testing.T) {
	page := func(body string) string { return "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n" + body }
	tl := newTools(t, true)
	tl.Extra = &Extra{Accounts: map[string]Account{"alice": {}, "bob": {}}}
	out := tl.seeMenus("http://t.test/", []string{"alice", "bob", anonymous}, []string{
		page(`<a href="/out?csrf=0123456789abcdef0123">x</a><a href='/shop#a'>x</a><a href="http://other.test/a">x</a><a href="javascript:go()">x</a>`),
		page(`<a href="/out?csrf=fedcba98765432100123">x</a><a href=/shop>x</a><a class="b" href="?page=customer_accounts&amp;all=1">x</a><a href="/orders/delete/3">x</a>`), page("")})
	if !strings.Contains(out, "links of bob's on http://t.test/: http://t.test/?page=customer_accounts&all=1. Request") || strings.Contains(out, "alice") {
		t.Error(out)
	}
	// who can't open a page isn't told of its links to pages for everybody, only of what stands under it
	out = tl.seeMenus("http://t.test/orders/7", []string{"alice", "bob"}, []string{"HTTP/1.1 403 Forbidden\r\n\r\n", page(`<a href="/products/5">x</a><a href="7/invoice">x</a><a href="/orders/7/invoice">x</a>`)})
	if !strings.Contains(out, ": http://t.test/orders/7/invoice. Request") {
		t.Error(out)
	}
}
