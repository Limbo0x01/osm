package bounty

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"osm/internal/scope"
)

// h1 makes HackerOne's targets: in scope, and out of it.
func h1(in, out []string) string {
	list := func(ids []string, ok bool) string {
		var l []string
		for _, id := range ids {
			kind, note := "URL", ""
			if k, rest, found := strings.Cut(id, " :: "); found {
				kind, id = k, rest
			}
			id, note, _ = strings.Cut(id, " ## ")
			i, _ := json.Marshal(id)
			n, _ := json.Marshal(note)
			l = append(l, fmt.Sprintf(`{"asset_identifier":%s,"asset_type":%q,"availability_requirement":null,"confidentiality_requirement":"high","eligible_for_bounty":false,"eligible_for_submission":%v,"instruction":%s,"integrity_requirement":null,"max_severity":"none"}`, i, kind, ok, n))
		}
		return "[" + strings.Join(l, ",") + "]"
	}
	return `{"in_scope":` + list(in, true) + `,"out_of_scope":` + list(out, false) + `}`
}

func TestConvert(t *testing.T) {
	for name, c := range map[string]struct {
		in, out []string
		yes, no string // what the scope must let through and what not
	}{
		"exact host":         {[]string{"App.Example.com", "https://www.example.com/"}, nil, "app.example.com www.example.com", "a.app.example.com example.com evilapp.example.com app.example.com.evil.com"},
		"wildcard":           {[]string{"WILDCARD :: *.example.com", "https://*.example.org/*"}, nil, "a.example.com a.b.example.com x.example.org", "example.com evilexample.com example.org"},
		"wildcard and apex":  {[]string{"*.example.com", "example.com"}, nil, "a.example.com example.com", "example.org"},
		"list":               {[]string{"a.example.com, b.example.com"}, nil, "a.example.com b.example.com", "c.example.com"},
		"networks":           {[]string{"CIDR :: 203.0.113.0/24", "IP_ADDRESS :: 198.51.100.7", "CIDR :: 2001:db8::/48", "https://[2001:db9::1]/"}, nil, "203.0.113.9 198.51.100.7 [2001:db8::5] [2001:db9::1]", "203.0.114.1 198.51.100.8 [2001:db8:1::1]"},
		"range":              {[]string{"CIDR :: 198.51.100.4 - 198.51.100.10"}, nil, "198.51.100.4 198.51.100.7 198.51.100.10", "198.51.100.3 198.51.100.11"},
		"default ports":      {[]string{"https://a.example.com:443/", "b.example.com:80"}, nil, "a.example.com b.example.com", "c.example.com"},
		"xn--":               {[]string{"xn--bcher-kva.example.com"}, nil, "xn--bcher-kva.example.com", "bcher.example.com"},
		"exclusion wins":     {[]string{"*.example.com", "b.example.com"}, []string{"blog.example.com", "https://b.example.com", "*.dev.example.com"}, "a.example.com", "blog.example.com a.blog.example.com b.example.com x.dev.example.com dev.example.com"},
		"only the apex out":  {[]string{"*.example.com"}, []string{"example.com"}, "a.example.com", "example.com"},
		"networks out":       {[]string{"CIDR :: 203.0.113.0/24", "IP_ADDRESS :: 198.51.100.7"}, []string{"CIDR :: 203.0.113.64/26", "OTHER :: 198.51.100.7", "203.0.113.5 - 203.0.113.6"}, "203.0.113.1", "203.0.113.65 203.0.113.5 203.0.113.6 198.51.100.7"},
		"part of a network":  {[]string{"CIDR :: 203.0.113.0/24", "a.example.com"}, []string{"203.0.113.*"}, "a.example.com", "203.0.113.1"},
		"path out":           {[]string{"*.example.com", "app.example.com", "c.example.com"}, []string{"https://app.example.com/blog", "c.example.com:8443", "https://d.example.com/?q=1"}, "a.example.com x.app.example.com", "app.example.com c.example.com d.example.com"},
		"any path out":       {[]string{"*.example.com"}, []string{"a.example.com/**", "b.example.com*"}, "c.example.com", "a.example.com b.example.com"},
		"glob out":           {[]string{"*.example.com", "app.example.com", "dev-1.example.com", "*.example.org", "*.qa.example.net"}, []string{"dev-*.example.com", "*qa.example.net"}, "app.example.com a.example.org", "a.example.com dev-1.example.com dev-2.example.com x.qa.example.net"},
		"placeholder out":    {[]string{"*.example.com", "*.example.org"}, []string{"<your-shop>.a.example.com"}, "a.example.org", "x.a.example.com"},
		"endings out":        {[]string{"www.example.com", "www.example.de", "a.example.org"}, []string{"www.example.(com|de)"}, "a.example.org", "www.example.com www.example.de"},
		"IDN out":            {[]string{"*.example.com", "xn--bcher-kva.example.org", "a.example.org"}, []string{"bücher.example.org", "ü.example.com"}, "a.example.org", "xn--bcher-kva.example.org xn--tda.example.com"},
		"prose out":          {[]string{"*.example.com", "a.example.org"}, []string{"OTHER :: shop.example.com (run by others), see also `help.example.com`.", "OTHER :: our status page ## https://status.example.com"}, "b.example.com a.example.org", "shop.example.com help.example.com status.example.com"},
		"note on a wildcard": {[]string{"*.example.com ## everything except shop.example.com", "a.example.com", "*.example.org ## Out of scope: pay.example.net", "*.example.net"}, nil, "a.example.com b.example.net", "shop.example.com b.example.com b.example.org pay.example.net"},
		"blacked out":        {[]string{"*.example.com", "a.example.com", "203.0.113.0/24"}, []string{"█████"}, "a.example.com", "b.example.com 203.0.113.1"},
		"app out":            {[]string{"github.com"}, []string{"SOURCE_CODE :: https://github.com/acme/old"}, "github.com", "gist.github.com"},
		"zones": {[]string{"a.example.com", "*.co.uk", "co.uk", "*.sch.uk", "*.com.au", "*.github.io", "*.s3.amazonaws.com", "*.com", "com", "*"}, nil, "a.example.com",
			"x.co.uk co.uk x.sch.uk x.com.au x.github.io x.s3.amazonaws.com x.com"},
		"own network": {[]string{"a.example.com", "localhost", "db.local", "127.0.0.1", "10.0.0.0/8", "192.168.1.1", "0.0.0.0/0", "192.0.0.0/8", "169.254.169.254", "::1", "::ffff:10.0.0.1", "fd00::/8", "::/0", "http://2130706433/"}, nil, "a.example.com",
			"localhost db.local 127.0.0.1 10.0.0.1 192.168.1.1 169.254.169.254 [::1] [fd00::1]"},
		"not clearly a host": {[]string{"a.example.com", "https://b.example.com/app", "b.example.com:8443", "<you>.example.com", "{x,y}.example.com", "www.*.example.com", "*example.com", "dev-*.example.com", "example.*", "All of example.com", "all",
			"c.example.com,", "*.d.example.com,uk", "ftp://e.example.com", "bücher.example.com", "203.0.113.7/24", "https://user@f.example.com", "GOOGLE_PLAY_APP_ID :: com.example.app", "SOURCE_CODE :: g.example.com", "OTHER :: h.example.com", "", "!i.example.com"}, nil,
			"a.example.com c.example.com", "b.example.com x.example.com x.y.example.com www.x.example.com example.com dev-1.example.com d.example.com x.d.example.com e.example.com xn--bcher-kva.example.com 203.0.113.7 f.example.com com.example.app g.example.com h.example.com i.example.com"},
	} {
		s, err := convert("hackerone", []byte(h1(c.in, c.out)))
		if err != nil {
			t.Error(name, err)
			continue
		}
		sc, err := scope.Parse(s.List)
		if err != nil {
			t.Error(name, err)
			continue
		}
		for _, h := range strings.Fields(c.yes) {
			if sc.CheckURL("https://"+h+"/") != nil {
				t.Errorf("%s: %s is refused by %s", name, h, s.List)
			}
		}
		for _, h := range strings.Fields(c.no) {
			if sc.CheckURL("https://"+h+"/") == nil {
				t.Errorf("%s: %s is allowed by %s", name, h, s.List)
			}
		}
	}
}

// What is left out, and what osm can't keep as written, is said with the reason.
func TestConvertTells(t *testing.T) {
	s, err := convert("hackerone", []byte(h1([]string{"*.example.com", "app.example.com", "https://www.example.com/shop", "https://www.example.org/shop", "HARDWARE :: a router"},
		[]string{"https://app.example.com/blog", "OTHER :: denial of service", "app.example.com/blog"})))
	if err != nil {
		t.Fatal(err)
	}
	left, inexact := fmt.Sprint(s.Left), fmt.Sprint(s.Inexact)
	for _, w := range []string{"www.example.org/shop only a part", "a router not a web asset (hardware)", "app.example.com excluded by the program"} {
		if !strings.Contains(left, w) {
			t.Errorf("no %q in %s", w, left)
		}
	}
	if strings.Contains(left, "www.example.com") { // *.example.com holds it
		t.Error(left)
	}
	for _, w := range []string{"app.example.com/blog excluded as a whole: app.example.com", "denial of service words only"} {
		if !strings.Contains(inexact, w) {
			t.Errorf("no %q in %s", w, inexact)
		}
	}
}

func TestConvertFails(t *testing.T) {
	ok := h1([]string{"a.example.com"}, nil)
	var many []string
	for i := range maxRules + 1 {
		many = append(many, fmt.Sprintf("h%d.example.com", i))
	}
	for name, raw := range map[string]string{
		"nothing usable": h1([]string{"everything"}, nil),
		"all excluded":   h1([]string{"a.example.com"}, []string{"*.example.com"}),
		"too many":       h1(many, nil),
		"new field":      strings.Replace(ok, `"asset_type"`, `"paused":true,"asset_type"`, 1),
		"new list":       strings.Replace(ok, `{"in_scope"`, `{"limited_scope":[],"in_scope"`, 1),
		"no out list":    `{"in_scope":[]}`,
		"null list":      `{"in_scope":[],"out_of_scope":null}`,
		"strings":        `{"in_scope":["a.example.com"],"out_of_scope":[]}`,
		"no verdict":     strings.Replace(ok, `"eligible_for_submission":true,`, "", 1),
		"no name":        strings.Replace(ok, `"asset_identifier":"a.example.com",`, "", 1),
		"no targets":     ``,
	} {
		if s, err := convert("hackerone", []byte(raw)); err == nil {
			t.Error(name, "gave", s.List)
		}
	}
	// not open to reports, though it stands in the list of what is in scope
	s, err := convert("hackerone", []byte(strings.Replace(h1([]string{"b.example.com", "*.example.com"}, nil), `submission":true`, `submission":false`, 1)))
	if err != nil || s.List != "*.example.com,!*.b.example.com,!b.example.com"+own {
		t.Error(s.List, err)
	}
}

const (
	bugcrowd = `[{"name":"Acme","url":"https://bugcrowd.com/engagements/acme-mbb","allows_disclosure":false,"managed_by_bugcrowd":true,"safe_harbor":"full","max_payout":1500,"targets":{
"in_scope":[{"type":"website","target":"https://www.example.com/","uri":"https://www.example.com/","name":"Website","ipAddress":null},{"type":"api","target":"*.example.org","uri":null,"name":"API","ipAddress":""},{"type":"android","target":"com.example.app","uri":"","name":"App","ipAddress":null}],
"out_of_scope":[{"type":"other","target":"Shop","uri":"https://shop.example.org","name":"Shop","ipAddress":null}]}}]`
	intigriti = `[{"id":"1-2","name":"Acme BBP","company_handle":"acme","handle":"acmebbp","url":"https://www.intigriti.com/programs/acme/acmebbp/detail","status":"open","confidentiality_level":"public","tacRequired":false,"twoFactorRequired":false,"min_bounty":{"value":0,"currency":"EUR"},"max_bounty":{"value":1,"currency":"EUR"},"targets":{
"in_scope":[{"type":"wildcard","endpoint":"*.example.com","description":null,"impact":"Tier 1"},{"type":"iprange","endpoint":"198.51.100.0 - 198.51.100.127","description":null,"impact":"No Bounty"}],
"out_of_scope":[{"type":null,"endpoint":"status.example.com","description":null,"impact":null}]}},
{"id":"3","name":"Acme 2","company_handle":"acme","handle":"two","status":"open","targets":{"in_scope":[],"out_of_scope":[]}},
{"id":"4","name":"Shut","company_handle":"shut","handle":"shut","status":"suspended","targets":{"in_scope":[{"type":"url","endpoint":"a.example.com"}],"out_of_scope":[]}}]`
	yeswehack = `[{"id":"acme-bb","name":"Acme","public":true,"disabled":false,"managed":null,"min_bounty":50,"max_bounty":3000,"targets":{
"in_scope":[{"target":"https://app.example.com","type":"web-application"},{"target":"https://pay.example.(com|de)","type":"api"}],
"out_of_scope":[{"target":"All domains not listed in the above list of 'Scopes'","type":"other"}]}}]`
)

func serve(t *testing.T, h http.HandlerFunc) {
	srv := httptest.NewServer(h)
	d, c, m := DataURL, ChangedURL, maxData
	DataURL, ChangedURL = srv.URL+"/%s", srv.URL+"/changed/%s"
	t.Cleanup(func() { srv.Close(); DataURL, ChangedURL, maxData = d, c, m })
}

// every import ends with the user's own side, excluded
var own = "," + strings.Join(ownSide, ",")

func TestFetch(t *testing.T) {
	hackerone := `[{"handle":"acme","id":7,"name":"Acme","submission_state":"open","url":"https://hackerone.com/acme","website":"","targets":` + h1([]string{"*.example.com"}, []string{"b.example.com"}) + `}]`
	serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.UserAgent() != "osm" {
			t.Error("user agent", r.UserAgent())
		}
		body, ok := map[string]string{"/hackerone": hackerone, "/bugcrowd": bugcrowd, "/intigriti": intigriti, "/yeswehack": yeswehack,
			"/changed/hackerone": `[{"commit":{"committer":{"date":"2027-01-01T10:05:05Z"}}}]`}[r.URL.Path]
		if !ok {
			w.WriteHeader(403)
		}
		fmt.Fprint(w, body)
	})
	for ref, want := range map[string]string{
		"h1:acme": "*.example.com,!*.b.example.com,!b.example.com", "HackerOne:ACME": "*.example.com,!*.b.example.com,!b.example.com",
		"https://hackerone.com/acme/policy_scopes?type=team": "*.example.com,!*.b.example.com,!b.example.com",
		"bugcrowd:acme-mbb":                         "www.example.com,*.example.org,!*.shop.example.org,!shop.example.org",
		"https://bugcrowd.com/engagements/acme-mbb": "www.example.com,*.example.org,!*.shop.example.org,!shop.example.org",
		"intigriti:acmebbp":                         "*.example.com,198.51.100.0/25,!*.status.example.com,!status.example.com",
		"https://app.intigriti.com/researcher/programs/acme/acmebbp/detail": "*.example.com,198.51.100.0/25,!*.status.example.com,!status.example.com",
		"yeswehack:acme-bb":                      "app.example.com",
		"https://yeswehack.com/programs/acme-bb": "app.example.com",
	} {
		p, err := Fetch(t.Context(), ref)
		if err != nil || p.List != want+own {
			t.Errorf("%s: %+v %v", ref, p, err)
		} else if p.Changed.IsZero() == (p.Platform == "hackerone") {
			t.Error(ref, "changed", p.Changed)
		}
	}
	for ref, want := range map[string]string{
		"": "name a public program", "acme": "name a public program", "h1:": "name a public program", "x:acme": "name a public program", "https://evil.test/acme": "name a public program",
		"https://hackerone.com.evil.test/acme": "name a public program", "https://hackerone.com/": "name a public program",
		"h1:acmee": "Close to it: acme", "h1:zzz": "no public program", "intigriti:acme": "several programs of that name: acme/acmebbp, acme/two", "intigriti:shut": "isn't open",
	} {
		if p, err := Fetch(t.Context(), ref); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v %v", ref, p, err)
		}
	}
}

// Half a list could lack the exclusions.
func TestFetchFailsClosed(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, yeswehack) }))
	defer other.Close()
	for name, h := range map[string]http.HandlerFunc{
		"truncated JSON": func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, yeswehack[:len(yeswehack)-2]) },
		"cut off": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "99999")
			fmt.Fprint(w, yeswehack)
		},
		"too large":  func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, yeswehack) },
		"redirect":   func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL, http.StatusFound) },
		"error":      func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500); fmt.Fprint(w, yeswehack) },
		"not a list": func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `{"programs":[]}`) },
	} {
		t.Run(name, func(t *testing.T) {
			serve(t, h)
			if name == "too large" {
				maxData = len(yeswehack) - 1
			}
			if p, err := Fetch(t.Context(), "yeswehack:acme-bb"); err == nil {
				t.Error(p)
			}
		})
	}
}
