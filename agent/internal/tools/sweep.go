package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"osm/internal/evidence"
)

// Fewer, smaller steps for a hunt: one request_as call asks as every account and over a range of ids, a page's scripts
// are read for API addresses, and answers lose the headers that never matter.

const (
	everyone  = "all" // request_as: every account and anonymous
	maxSweep  = 30    // ids in one range
	maxList   = 40    // addresses in one list
	maxProofs = 6     // replayed per call
	maxPieces = 60    // scripts read because another names them, per script tag
	maxTags   = 24    // script tags read per page
	sample    = 1200  // chars shown of each different answer
	listed1   = 250   // and of each address of a list
)

// SameForAll notes ids that all got one and the same answer: whatever the server does there, it isn't looking up that id.
const SameForAll = "the same answer for each of these ids"

var (
	rangeRE  = regexp.MustCompile(`\{(\d{1,15})-(\d{1,15})\}`)
	scriptRE = regexp.MustCompile("(?i)<script[^>]+src=[\"']?([^\"' >]+)|<link[^>]+href=[\"']?([^\"' >]+\\.m?js)[\"' >]|import\\([\"'`]([^\"'`]+\\.m?js)[\"'`]\\)")
	prefixRE = regexp.MustCompile("[\"'`](/?[A-Za-z][\\w-]{2,}/)[\"'`]")
	paramRE  = regexp.MustCompile("[?&]([A-Za-z][\\w-]{1,30})=[\"'`$]") // "?report_id=" + id
	inlineRE = regexp.MustCompile(`base64,[A-Za-z0-9+/=]+`)             // pictures: random text full of slashes
	// a path in a page, a script or an answer; only those with an api-like part count
	pathRE  = regexp.MustCompile(`(?:https?://[\w.:-]+)?/?[A-Za-z_][\w-]*(?:/(?:[\w.-]|\$?\{[\w.]+\}|<\w+>|:\w+)+)+`)
	apiRE   = regexp.MustCompile(`(^|/)(api|rest|graphql|v\d+)(/|$)`)
	assetRE = regexp.MustCompile(`(?i)\.(js|css|map|png|jpe?g|svg|gif|ico|woff2?|html?|py|txt|md)$`)
	// headers that say nothing about the app
	dullRE = regexp.MustCompile(`(?i)^(date|connection|keep-alive|transfer-encoding|content-length|vary|etag|age|expires|pragma|cache-control|accept-ranges|last-modified|strict-transport-security|referrer-policy|permissions-policy|x-frame-options|x-content-type-options|x-xss-protection|x-dns-prefetch-control|x-download-options|x-permitted-cross-domain-policies|cross-origin-\S+|origin-agent-cluster|feature-policy|x-recruiting):`)
)

// APIPaths: the API-like addresses in s, as written, each once.
func APIPaths(s string) []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range pathRE.FindAllString(s, -1) {
		if !seen[p] && apiRE.MatchString(p) && !assetRE.MatchString(p) {
			seen[p], out = true, append(out, p)
		}
	}
	return out
}

// brief drops a response's dull headers.
func brief(out string) string {
	if !strings.HasPrefix(out, "HTTP/") {
		return out
	}
	head, body, ok := strings.Cut(strings.ReplaceAll(out[:min(len(out), 16<<10)], "\r\n", "\n"), "\n\n")
	if !ok {
		body = ""
	}
	if len(out) > 16<<10 {
		body += out[16<<10:]
	}
	ls := slices.DeleteFunc(strings.Split(head, "\n"), dullRE.MatchString)
	return strings.TrimSpace(strings.Join(ls, "\n") + "\n\n" + body)
}

func bodyOf(out string) string {
	_, b, ok := strings.Cut(out, "\r\n\r\n")
	if !ok {
		_, b, _ = strings.Cut(out, "\n\n")
	}
	return b
}

// Common in a URL stands for each of commonPaths: lists apps have for staff and often don't link.
const Common = "{common}"

var commonPaths = strings.Fields(`users users/all users/list accounts accounts/all customers customers/all members profiles
	admin admin/users admin/users/all admin/accounts admin/orders admin/logs admin/stats management management/users
	management/users/all management/orders manage/users internal/users staff/users orders/all export logs debug config`)

var underID = regexp.MustCompile(`/\d+/`)

// wholeList: several addresses with spaces between them, of which all but the first may be paths on its host.
func wholeList(list string) string {
	fs := strings.Fields(list)
	if u, err := url.Parse(fs[0]); err == nil && u.Host != "" {
		for i, f := range fs {
			if strings.HasPrefix(f, "/") && !strings.HasPrefix(f, "//") {
				fs[i] = u.Scheme + "://" + u.Host + f
			}
		}
	}
	return strings.Join(fs, " ")
}

// atOnce: how many requests go out at a time. Another's server gets few; on the user's own machine a slow address shouldn't hold up the rest.
func (t *Tools) atOnce() int {
	if Here(t.Scope) {
		return 16
	}
	return 4
}

// MayGuess: whether osm may ask this target for addresses that nothing links to. Many programs don't want it, so the user says; on the
// user's own machine nobody minds.
func (t *Tools) MayGuess() bool { return t.Extra != nil && t.Extra.Guess || Here(t.Scope) }

// commonHow tells the model of {common}, where it may be used.
func (t *Tools) commonHow() string {
	if !t.MayGuess() {
		return ""
	}
	return " {common} at its end tries the usual unlinked staff lists: /api/{common}. After a 401 or 403, {bypass} right behind the path tries its other spellings: /admin{bypass}."
}

// expand: the URLs of one {1-20} range, of {common} or of a list; the URL itself without one.
func expand(rawURL string) ([]string, error) {
	if fs := strings.Fields(rawURL); len(fs) > 1 {
		var us []string
		for _, u := range fs {
			if !slices.Contains(us, u) {
				us = append(us, u)
			}
		}
		if len(us) > maxList || rangeRE.MatchString(rawURL) || strings.Contains(rawURL, Common) {
			return nil, fmt.Errorf("a list takes up to %d addresses, without a range or %s", maxList, Common)
		}
		return us, nil
	}
	if before, after, ok := strings.Cut(rawURL, Common); ok {
		if rangeRE.MatchString(rawURL) || !strings.HasSuffix(before, "/") || after != "" || underID.MatchString(before) {
			return nil, fmt.Errorf("%s goes at the end of an API's root, as /api/%s, not under one object or with a range", Common, Common)
		}
		var us []string
		for _, p := range commonPaths {
			us = append(us, before+p)
		}
		return us, nil
	}
	m := rangeRE.FindStringSubmatchIndex(rawURL)
	if m == nil {
		return []string{rawURL}, nil
	}
	from, _ := strconv.Atoi(rawURL[m[2]:m[3]])
	to, _ := strconv.Atoi(rawURL[m[4]:m[5]])
	if to < from || to-from >= maxSweep {
		return nil, fmt.Errorf("a range goes up, over at most %d ids", maxSweep)
	}
	var us []string
	for i := from; i <= to; i++ {
		us = append(us, rawURL[:m[0]]+strconv.Itoa(i)+rawURL[m[1]:])
	}
	return us, nil
}

var numbersRE = regexp.MustCompile(`\d+`)

// sameButNumbers: a list that walks through ids.
func sameButNumbers(list string) bool {
	seen := map[string]bool{}
	for _, u := range strings.Fields(list) {
		k := numbersRE.ReplaceAllString(u, "0")
		if seen[k] {
			return true
		}
		seen[k] = true
	}
	return false
}

// sweeps: this request_as call is one for sweep.
func (t *Tools) sweeps(name, rawURL string) bool {
	_, own := t.Extra.Accounts[everyone] // an account that has the name
	return name == everyone && !own || strings.Contains(rawURL, " ") || rangeRE.MatchString(rawURL) || strings.Contains(rawURL, Common)
}

// sweep GETs every URL of a range as every account asked for, says who got what and whose data it holds, and proves the
// leaks. A line per URL: "URL  alice 200, bob 403; ...", which the hunt's log is read back from.
func (t *Tools) sweep(ctx context.Context, name, method, rawURL, body string) Result {
	in := method + " " + rawURL + " as " + name
	refuse := func(why string) Result { return Result{Input: in, Out: "(not run: " + why + ")"} }
	if method != "GET" || body != "" {
		return refuse("account all, a list and a {1-20} range are for GET without a body")
	}
	list := strings.Contains(rawURL, " ")
	if t.Extra.Look && len(t.accountNames()) == 0 && (rangeRE.MatchString(rawURL) || list && sameButNumbers(rawURL)) { // without own accounts every record found is a stranger's
		return refuse("a read-only hunt never walks through ids: they are other people's records. Send one that can't exist, such as OSM-NOT-REAL-0")
	}
	if strings.Contains(rawURL, Common) && !t.MayGuess() {
		return refuse("guessing addresses that nothing links to is off. Only the user can allow it for this target, with /rules guess")
	}
	urls, err := expand(rawURL)
	if err != nil {
		return refuse(err.Error())
	}
	names := []string{name}
	if _, own := t.Extra.Accounts[everyone]; name == everyone && !own {
		names = append(t.accountNames(), anonymous)
	}
	who := make([]Account, len(names))
	for _, u := range urls { // each one: a range may sit in the host
		for i, n := range names {
			if who[i], err = t.login(n, u); err != nil {
				return Result{Input: in, Blocked: err.Error(), Out: "(not run: " + err.Error() + ")"}
			}
		}
	}
	again := len(urls) > 1
	for _, u := range urls {
		for _, n := range names {
			again = again && t.asked[n+" "+u]
		}
	}
	if again {
		return refuse("you asked for exactly these as " + strings.Join(names, ", ") + " before and nothing was changed since: the answers are the same. Go on with another address, or finish")
	}
	shape, lo, hi := "", 0, 0
	if m := rangeRE.FindStringSubmatchIndex(rawURL); m != nil {
		shape = rawURL[:m[0]] + "{}" + rawURL[m[1]:]
		lo, _ = strconv.Atoi(rawURL[m[2]:m[3]])
		hi, _ = strconv.Atoi(rawURL[m[4]:m[5]])
		if w := t.walk[shape]; w[1] >= 2 && lo == w[0]+1 {
			return refuse(fmt.Sprintf("the last %d ranges here found nothing, so going on up won't either. Use ids near ones you have seen in answers, or go on with another address", w[1]))
		}
	}
	if r, ok := t.allowed(ctx, "request_as", in); !ok {
		return r
	}
	headOnly := t.Extra.Look && len(t.accountNames()) == 0 && strings.Contains(rawURL, Common)
	if headOnly { // an open staff list would send every stranger's record: its headers show that it's open
		method = "HEAD"
	}
	start := time.Now()
	outs := make([][]string, len(urls))
	slots, leak := make(chan struct{}, t.atOnce()), atomic.Int32{} // leak: the address whose answer ends the range
	leak.Store(int32(len(urls)))
	if t.Extra.OneBug { // one at a time, and no more of other people's records than show the bug
		slots = make(chan struct{}, 1)
	}
	var wg sync.WaitGroup
	for i, u := range urls {
		outs[i] = make([]string, len(names))
		for j := range names {
			wg.Add(1)
			slots <- struct{}{}
			go func(i, j int, u string) {
				defer func() { <-slots; wg.Done() }()
				if t.stopped(u) || i > int(leak.Load()) {
					return
				}
				outs[i][j], _ = t.fetch(ctx, who[j], method, u, "")
				for _, owner := range t.accountNames() {
					if t.Extra.OneBug && owner != names[j] && leaked(t.usable(t.Extra.Accounts[owner], u), outs[i][j]) != "" {
						leak.Store(int32(i))
					}
				}
			}(i, j, u)
		}
	}
	wg.Wait()
	cut := ""
	for i, u := range urls { // stopped half-way: what wasn't asked must not read as asked
		if (t.stopped(u) || i > int(leak.Load())) && slices.Contains(outs[i], "") {
			cut = fmt.Sprintf("\n(%d of %d addresses were not requested: osm stopped)", len(urls)-i, len(urls))
			if urls, outs = urls[:i], outs[:i]; i == 0 {
				return Result{Input: in, Out: strings.TrimSpace(cut), Took: time.Since(start)}
			}
			break
		}
	}
	for _, u := range urls {
		for _, n := range names {
			if t.asked == nil {
				t.asked = map[string]bool{}
			}
			t.asked[n+" "+u] = true
		}
	}

	if shape != "" {
		if t.walk == nil {
			t.walk = map[string][2]int{}
		}
		empty := !slices.ContainsFunc(outs, func(o []string) bool {
			return slices.ContainsFunc(o, func(s string) bool { return strings.HasPrefix(status(s), "2") })
		})
		if n := t.walk[shape][1]; empty {
			t.walk[shape] = [2]int{hi, n + 1}
		} else {
			delete(t.walk, shape)
		}
	}

	res := Result{Input: in, Ran: true}
	var lines, samples []string
	menus := ""
	last, from := "", 0 // ids in a row where nobody got anything, or all got the same: one line
	var proofs strings.Builder
	shown, proved, most, size := map[string]bool{}, 0, maxProofs, sample
	if list { // each address may be another bug, and another kind of object
		most, size = len(urls), listed1
	}
	for i, u := range urls {
		var st, notes, in []string
		said := false
		first := map[string]string{} // answer -> who got it first
		for j, n := range names {
			out := outs[i][j]
			code := status(out)
			if code == "" {
				code = "000" // no answer
			}
			st = append(st, n+" "+code)
			b := bodyOf(out)
			if code[0] == '2' && b != "" {
				in = append(in, n)
				if f, same := first[b]; same {
					notes = append(notes, n+" gets the same as "+f)
				} else {
					first[b] = n
				}
			}
			for _, owner := range t.accountNames() {
				if leaked(t.usable(t.Extra.Accounts[owner], u), out) != "" {
					notes = append(notes, n+" sees "+owner+"'s private data")
				}
			}
			// every different answer for one URL; for a range one object is enough to know its fields, for a list one each
			if !shown[b] && (len(urls) == 1 || code[0] == '2' && (len(shown) == 0 || list && !said)) {
				shown[b], said = true, true
				s := []rune(brief(out))
				if list {
					s = []rune(strings.TrimSpace(b))
				}
				text := string(s[:min(len(s), size)])
				if len(s) > size {
					text += fmt.Sprintf("… [%d more chars: request it as %s alone]", len(s)-size, n)
				}
				samples = append(samples, "--- as "+n+": "+u+"\n"+text)
			}
			if p := (*Result)(nil); proved < most && !t.stopped(u) {
				if p = t.spot(ctx, n, u, out); p != nil {
					proved++
					proofs.WriteString("\n\n[osm] checked:\n" + p.Out)
					res.Also = append(res.Also, p.Verdict)
				}
			}
		}
		if s := t.forOthers(u, in); s != "" {
			notes = append(notes, s)
		} else if s := t.keptFrom(u, names, outs[i]); s != "" {
			notes = append(notes, s)
		}
		if method == "GET" {
			menus += t.seeMenus(u, names, outs[i])
		}
		all := strings.Join(st, ", ")
		if m := rangeRE.FindStringSubmatchIndex(rawURL); m != nil {
			lo, _ := strconv.Atoi(rawURL[m[2]:m[3]])
			now := all
			if strings.Contains(all, " 2") {
				for _, out := range outs[i] {
					now += "\x00" + bodyOf(out)
				}
			}
			if now != last {
				last, from = now, lo+i
			} else {
				lines = lines[:len(lines)-1]
				u = fmt.Sprintf("%s{%d-%d}%s", rawURL[:m[0]], from, lo+i, rawURL[m[1]:])
				if now != all {
					notes = append([]string{SameForAll}, notes...)
				}
			}
		}
		l := u + "  " + all
		if len(notes) > 0 {
			l += "; " + strings.Join(notes, "; ")
		}
		lines = append(lines, l)
	}
	if strings.Contains(rawURL, Common) {
		lines = foldCommon(urls, outs, lines)
	}
	res.Also = slices.DeleteFunc(res.Also, func(v *evidence.Verdict) bool { return v == nil })
	if headOnly {
		cut += "\n(only headers were asked for: a 200 with JSON may be an open list. Report it, and read no more than one record, with limit=1 or the like if the API has that)"
	}
	{
		var src []jwtSource
		for i, u := range urls {
			src = append(src, jwtSource{"address", u})
			for _, o := range outs[i] {
				src = append(src, jwtSource{"answer", o})
			}
		}
		menus += jwtNote(src...)
	}
	var corsLeadsSeen []corsSeen
	for i, u := range urls {
		for _, o := range outs[i] {
			corsLeadsSeen = append(corsLeadsSeen, corsSeen{u, o})
		}
	}
	var gql []string
	for i, u := range urls {
		gql = append(gql, graphqlLeads([]string{u})...)
		for _, o := range outs[i] {
			gql = append(gql, gqlAnswerLeads(u, o)...)
		}
	}
	res.Out = strings.Join(lines, "\n") + cut + "\n\n" + strings.Join(samples, "\n\n") + proofs.String() + menus + corsNote(corsLeadsSeen) + graphqlNote(gql)
	{
		var bodies []string
		for _, o := range outs {
			for _, s := range o {
				bodies = append(bodies, bodyOf(s))
			}
		}
		if len(t.accountNames()) > 0 {
			res.Out += accessLeads(urls, bodies...)
		}
		res.Out += massAssignNote(nil, bodies...)
	}
	if len(urls) == 1 {
		for _, out := range outs[0] {
			res.Out += t.scripts(ctx, rawURL, out)
		}
	}
	res.Took = time.Since(start)
	return res
}

// sizeRE tells answers without a body (HEAD) apart.
var sizeRE = regexp.MustCompile(`(?im)^content-(length|type):[^\r\n]*`)

// foldCommon: guesses that nobody got, or that got the page this app gives for any address, are one line.
func foldCommon(urls []string, outs [][]string, lines []string) []string {
	n := map[string]int{}
	key := func(i int) string {
		k, ok := "", false
		for _, o := range outs[i] {
			ok = ok || strings.HasPrefix(status(o), "2")
		}
		for _, o := range outs[i] {
			if k += status(o) + " "; ok {
				k += bodyOf(o) + strings.Join(sizeRE.FindAllString(o, -1), " ") + "\x00"
			}
		}
		return k
	}
	for i := range urls {
		n[key(i)]++
	}
	var out []string
	rest := 0
	for i := range urls {
		if n[key(i)] > 3 {
			rest++
			continue
		}
		out = append(out, lines[i])
	}
	if rest > 0 {
		out = append(out, fmt.Sprintf("(%d other common addresses: nothing there)", rest))
	}
	return out
}

// changesRE: a description or an operation's name that starts with such a word: "Creates and populates the database".
var changesRE = regexp.MustCompile(`(?i:^\W*` + drasticWord + `)(?:(?:s|es)?\b|_|[A-Z])`)

// spec lists the addresses in an OpenAPI or Swagger description, reads first; "" when out isn't one. acts: the paths
// whose GET changes something, by what is written about it.
func spec(out string) (text string, acts []string) {
	var d struct {
		OpenAPI, Swagger, BasePath string
		Paths                      map[string]map[string]json.RawMessage
	}
	if json.Unmarshal([]byte(bodyOf(out)), &d) != nil || d.OpenAPI+d.Swagger == "" || len(d.Paths) == 0 {
		return "", nil
	}
	var gets, others []string
	for p, ops := range d.Paths {
		for m, raw := range ops {
			var op struct {
				Summary, Description, OperationID string
				Parameters                        []struct {
					Name, In string
				}
			}
			json.Unmarshal(raw, &op) // "parameters" and "summary" stand beside the methods: skipped below
			q := ""
			for _, a := range op.Parameters {
				if a.In == "query" {
					q += map[bool]string{true: "?", false: "&"}[q == ""] + a.Name + "="
				}
			}
			switch m = strings.ToUpper(m); m {
			case "GET":
				full := strings.TrimSuffix(d.BasePath, "/") + p
				if len(full) > 1 && slices.ContainsFunc([]string{op.Summary, op.Description, op.OperationID[strings.LastIndex(op.OperationID, ".")+1:]}, changesRE.MatchString) {
					acts, others = append(acts, full), append(others, "GET "+full)
					continue
				}
				gets = append(gets, strings.TrimSuffix(d.BasePath, "/")+p+q)
			case "POST", "PUT", "PATCH", "DELETE":
				others = append(others, m+" "+strings.TrimSuffix(d.BasePath, "/")+p)
			}
		}
	}
	slices.Sort(gets)
	slices.Sort(others)
	list := func(l []string) string {
		if len(l) > 100 {
			l = append(l[:100], fmt.Sprintf("… %d more", len(l)-100))
		}
		return strings.Join(l, "\n")
	}
	return "\n\n[osm] Every address in this API description, so there is no need to parse it.\nGET:\n" + list(gets) + "\nThese change something:\n" + list(others), acts
}

// scripts lists the API addresses in an API description or in a page's scripts, each once per agent and fetched once per
// job; "" = nothing new.
func (t *Tools) scripts(ctx context.Context, pageURL, out string) string {
	if s, acts := spec(out); s != "" {
		t.learnActs(acts)
		if t.told[pageURL] {
			return ""
		}
		if t.told == nil {
			t.told = map[string]bool{}
		}
		t.told[pageURL] = true
		return s
	}
	page, err := url.Parse(pageURL)
	if err != nil || !strings.Contains(strings.ToLower(out[:min(len(out), 4096)]), "text/html") {
		return ""
	}
	var srcs []string
	for _, m := range scriptRE.FindAllStringSubmatch(out, -1) {
		srcs = append(srcs, m[1]+m[2]+m[3])
	}
	return t.readScripts(ctx, page, srcs, out)
}

// readScripts tells what stands in these scripts of a page and in those they load. out: the page itself.
func (t *Tools) readScripts(ctx context.Context, page *url.URL, srcs []string, out string) string {
	var b, code strings.Builder // code: the page and its scripts
	code.WriteString(out)
	files, bad, n := []script{}, []string{}, 0
	type read struct { // a script tag's code and the addresses in it
		name, js string
		paths    []string
	}
	var tags []read
	for _, s := range srcs {
		src, err := page.Parse(s)
		if err != nil || n == maxTags {
			continue
		}
		u := src.String()
		if _, err := t.login(anonymous, u); t.told[u] || err != nil {
			continue
		}
		if t.told == nil {
			t.told = map[string]bool{}
		}
		t.told[u] = true
		s := t.shared()
		s.sentMu.Lock()
		text, done := s.read[u]
		s.sentMu.Unlock()
		if done {
			b.WriteString(text)
			continue
		}
		if _, ok := t.allowed(ctx, "http_request", "curl -s -i -m 20 -X GET "+u); !ok {
			continue
		}
		n++
		got, unread := t.pieces(ctx, src)
		files, bad = append(files, got...), append(bad, unread...)
		var all strings.Builder
		for _, f := range got {
			all.WriteString(f.code + "\n")
		}
		js := all.String()
		if paths := APIPaths(js); len(paths) > 0 {
			text = scriptText(src.Path, js, paths)
			t.keepPaths(u, paths)
			tags = append(tags, read{src.Path, js, paths})
		}
		code.WriteString(js)
		s.sentMu.Lock()
		if s.read == nil {
			s.read = map[string]string{}
		}
		s.read[u] = text
		s.sentMu.Unlock()
	}
	found := readAll(files)
	if hs := hostsIn(files, page.Hostname()); len(hs) > 0 {
		found["host"] = hs
	}
	for _, x := range tags { // what the list of requests says isn't said twice
		b.WriteString(scriptText(x.name, x.js, slices.DeleteFunc(x.paths, listed(found["call"]))))
	}
	places := ""
	if t.Loaded("prove_xss") {
		if places = spots(code.String()); places != "" {
			places = "\n\n[osm] Try these with the proofs:" + places
		}
	}
	places += websocketNote(code.String())
	if places += t.readJS(ctx, page, files, found, bad); b.Len() == 0 {
		return places
	}
	return places + "\n\n[osm] API addresses in this page's scripts, so there is no need to search them:" + b.String()
}

var (
	readsRE = regexp.MustCompile("([\\w$]*)(\\)?)\\.get\\(\\s*[\"'`]([\\w.-]{1,40})[\"'`]")
	queryRE = regexp.MustCompile(`([\w$]+)\s*=\s*(?:new\s+URLSearchParams\b|new\s+URL\([^;]{0,80}\)\.searchParams)`)
	inPlace = regexp.MustCompile(`URLSearchParams\([^;]{0,80}$`)
	sendsRE = regexp.MustCompile("(?i)fetch\\(\\s*[\"'`]([^\"'`\\s]{2,120})[\"'`][^;]{0,600}?JSON\\.stringify\\(\\s*\\{([^{}]{0,300})\\}")
	placeRE = regexp.MustCompile(`(?i)\b(\w*(?:url|uri|webhook|callback|endpoint|feed)\w*)["']?\s*:`)
)

// spots names the places in a page's code worth a proof: address parameters its scripts read, and requests that send an
// address. "" when there are none.
// shortcut: only URLSearchParams and fetch with JSON, as most apps write them, and a name means the same in the whole page; add a pattern when a hunt misses one.
func spots(code string) string {
	var reads, sends []string
	names := []string{"searchParams", "urlParams"}
	for _, m := range queryRE.FindAllStringSubmatch(code, -1) {
		names = append(names, m[1])
	}
	for _, m := range readsRE.FindAllStringSubmatchIndex(code, -1) {
		who, name := code[m[2]:m[3]], code[m[6]:m[7]]
		query := slices.Contains(names, who) || m[4] >= 0 && inPlace.MatchString(code[max(0, m[0]-120):m[0]])
		if query && !slices.Contains(reads, name) && len(reads) < 20 {
			reads = append(reads, name)
		}
	}
	for _, m := range sendsRE.FindAllStringSubmatch(code, -1) {
		if f := placeRE.FindStringSubmatch(m[2]); f != nil && len(sends) < 20 {
			if s := m[1] + " (" + f[1] + ")"; !slices.Contains(sends, s) {
				sends = append(sends, s)
			}
		}
	}
	out := ""
	if len(reads) > 0 {
		out += "\n- prove_xss: a script here reads these address parameters: " + strings.Join(reads, ", ")
	}
	if len(sends) > 0 {
		out += "\n- prove_callback: these requests send an address, as JSON: " + strings.Join(sends, ", ")
	}
	return out
}

// pieces is a script and those it names, and so on: bundlers split an app into dozens, and the pages' addresses are in
// the last ones. Only what the scope allows, each once per agent.
func (t *Tools) pieces(ctx context.Context, first *url.URL) (all []script, bad []string) {
	seen := map[string]bool{first.String(): true}
	var size atomic.Int64
	for batch := []*url.URL{first}; len(batch) > 0; {
		got, own, miss := make([]string, len(batch)), make([][]script, len(batch)), make([]string, len(batch))
		slots := make(chan struct{}, t.atOnce())
		var wg sync.WaitGroup
		for i, u := range batch {
			wg.Add(1)
			slots <- struct{}{}
			go func() {
				defer func() { <-slots; wg.Done() }()
				if size.Load() > maxJS {
					miss[i] = fmt.Sprintf("%s (left out: over %d MB of code)", u, maxJS>>20)
					return
				}
				out := t.whole(ctx, u.String(), 8<<20)
				if strings.HasPrefix(status(out), "2") {
					own[i], miss[i] = t.originals(ctx, u, out)
					got[i] = inlineRE.ReplaceAllString(bodyOf(out), "")
				}
				size.Add(int64(len(got[i])))
				for _, f := range own[i] {
					size.Add(int64(len(f.code)))
				}
			}()
		}
		wg.Wait()
		var next []*url.URL
		for i, js := range got {
			if all = append(all, script{name: batch[i].Path, code: js, built: len(own[i]) > 0}); miss[i] != "" {
				bad = append(bad, miss[i])
			}
			all = append(all, own[i]...)
			for _, u := range late(batch[i], js) {
				if seen[u.String()] || t.told[u.String()] || len(seen) > maxPieces {
					continue
				}
				if _, err := t.login(anonymous, u.String()); err != nil {
					continue
				}
				seen[u.String()], t.told[u.String()] = true, true
				next = append(next, u)
			}
		}
		batch = next
	}
	return all, bad
}

func scriptText(name, js string, paths []string) string {
	if len(paths) > 80 {
		paths = append(paths[:80], "…")
	}
	head := "\n" + name + ":"
	text := head
	if len(paths) > 0 {
		text += "\n" + strings.Join(paths, "  ")
	}
	few := func(re *regexp.Regexp, label string) {
		var l []string
		for _, m := range re.FindAllStringSubmatch(js, -1) {
			if !slices.Contains(l, m[1]) && len(l) < 15 {
				l = append(l, m[1])
			}
		}
		if len(l) > 0 {
			text += "\n(" + label + ": " + strings.Join(l, "  ") + ")"
		}
	}
	few(prefixRE, "if an address gives 404, put one of these in front of it")
	if few(paramRE, "query parameters there"); text == head {
		return ""
	}
	return text
}
