package tools

import (
	"cmp"
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"osm/internal/evidence"
)

// Two more proofs that come from a fact the model can't supply: a script that ran in a real browser, and a request that
// reached osm from the target's own server.

//go:embed browser.py
var browserPy string

// Callback is where the target's server can reach osm (config.json "callback").
type Callback struct {
	Listen string `json:"listen,omitempty"` // address osm listens on while it waits, e.g. 172.17.0.1:9000; default 127.0.0.1, any port
	URL    string `json:"url,omitempty"`    // how the target reaches it, when that differs: a tunnel's public address
}

const (
	callbackWait = 6 * time.Second
	maxVariants  = 20 // urls in one call of prove_callback
)

// tidy: models write a payload into an address as it is.
var tidy = strings.NewReplacer(" ", "%20", "<", "%3C", ">", "%3E", `"`, "%22", "`", "%60")

func (t *Tools) refuse(in, why string) Result {
	return Result{Input: in, Out: "(not run: " + why + ")"}
}

// ProofTalk: the text is about bugs the "proofs" tools prove.
var ProofTalk = regexp.MustCompile(`(?i)\b(xss|ssrf|xxe|cross-site scripting|server-side request|sqli?|(command|code|shell|template) (injection|execution)|ssti|rce|lfi|(path|directory) traversal|file (read|inclusion)\w*)`)

// Offer has the tools a task is about ready from the first step, and says how a hunt goes with them; "" when it isn't
// about these. Models don't go looking in load for them.
func (t *Tools) Offer(ctx context.Context, task string) string {
	var how []string
	if t.Extra != nil && t.Extra.Caido != nil && !t.guided && caidoTalk.MatchString(task) {
		t.guided = true
		how = append(how, strings.TrimSpace(caidoGuide))
	}
	whole := t.offerRecon(ctx, task)
	if whole != "" {
		how = append(how, whole)
	}
	if s := t.offerMemory(task); s != "" && whole == "" { // recon shows the whole map
		how = append(how, s)
	}
	if x := t.Extra; x != nil && x.Recon != nil && x.Recon.Count() > 0 { // a new conversation's home is empty: what earlier ones found goes back into it
		t.scopeRecon()
		if s := t.reconLists(x.Recon); s != "" {
			how = append(how, strings.TrimSpace(s))
		}
	}
	if s := t.offerProofs(ctx, task); s != "" {
		how = append(how, s)
	}
	if s := t.OfferPlaybooks(task); s != "" && whole == "" { // recon names its own
		how = append(how, s)
	}
	return strings.Join(how, "\n\n")
}

func (t *Tools) offerProofs(ctx context.Context, task string) string {
	if t.Extra == nil || !t.Box.Net || !ProofTalk.MatchString(task) {
		return ""
	}
	t.load(ctx, "proofs")
	return "First open every page the app links to, several request_as calls in one reply: osm lists under each what its scripts take " +
		"from the address or send as one. Try each of those at once with prove_xss or prove_callback, and values that go to a database, a command, a template or a file with prove_injection. Then form fields and stored text " +
		"that come back in a page, and requests that take an address, a file to import or XML. Trying is quicker than reading source: " +
		"read it only when a proof fails and you need to know why. Only PROVEN counts."
}

func number() int64 {
	n, _ := rand.Int(rand.Reader, big.NewInt(9_000))
	return n.Int64() + 1_000
}

// place puts value where the marker is in a URL or a body, escaped for what is around it. n: how many markers there were.
func place(rawURL, body, value string) (string, string, int) {
	count := func(s string) int { return strings.Count(s, marker) + strings.Count(s, url.QueryEscape(marker)) }
	n := count(rawURL) + count(body)
	rawURL = fill(rawURL, value, false)
	switch bodyType(body) {
	case "application/json":
		body = fill(body, value, true)
	case formType:
		body = fill(body, value, false)
	default:
		body = strings.ReplaceAll(body, marker, value)
	}
	return rawURL, body, n
}

// variants: several addresses with spaces between them, each with the marker. A single one may have spaces in its payload.
func variants(rawURL string) []string {
	fs := strings.Fields(rawURL)
	if len(fs) == 0 {
		return []string{rawURL}
	}
	for _, f := range fs {
		if !strings.Contains(f, marker) || !strings.HasPrefix(f, "http") && !strings.HasPrefix(f, "/") {
			return []string{rawURL}
		}
	}
	return fs
}

// proveCallback sends a request with a one-time address of osm's in it, and waits for the target to call that address. A
// list of urls goes out side by side with one address each, and shares the wait.
func (t *Tools) proveCallback(ctx context.Context, name, method, rawURL, body string) Result {
	if method = strings.ToUpper(method); method == "" {
		method = "GET"
	}
	urls := variants(rawURL)
	for i := range urls {
		urls[i] = tidy.Replace(urls[i])
	}
	rawURL = strings.Join(urls, " ")
	in := method + " " + rawURL + " as " + name
	if body != "" {
		in += "\n" + body
	}
	if !headerName.MatchString(method) {
		return t.refuse(in, "bad method")
	}
	if len(urls) > maxVariants {
		return t.refuse(in, fmt.Sprintf("a list takes up to %d addresses", maxVariants))
	}
	var a Account
	for _, x := range urls {
		probe, _, n := place(x, body, "http://osm.invalid/x")
		if n == 0 {
			return t.refuse(in, "put "+marker+" in the url or the body, where the target takes an address: osm fills in its own")
		}
		var err error
		if a, err = t.login(name, probe); err != nil {
			return Result{Input: in, Blocked: err.Error(), Out: "(not run: " + err.Error() + ")"}
		}
	}
	cb := t.Extra.Callback
	listen := cb.Listen
	if listen == "" {
		listen = "127.0.0.1:0"
	}
	if r, ok := t.allowed(ctx, "request_as", in); !ok {
		return r
	}
	l, err := net.Listen("tcp", listen)
	if err != nil {
		return t.refuse(in, "osm can't listen for the callback: "+err.Error()+". The user sets where with /rules callback")
	}
	paths := make([]string, len(urls))
	for i := range paths {
		b := make([]byte, 12)
		rand.Read(b)
		paths[i] = "/" + hex.EncodeToString(b)
	}
	type call struct {
		i    int
		seen string
	}
	hit := make(chan call, 1)
	srv := &http.Server{ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := slices.Index(paths, r.URL.Path)
		if i < 0 {
			http.NotFound(w, r)
			return
		}
		select {
		case hit <- call{i, fmt.Sprintf("%s %s from %s, User-Agent: %.200s", r.Method, paths[i], r.RemoteAddr, r.UserAgent())}:
		default:
		}
		fmt.Fprintln(w, "osm")
	})}
	go srv.Serve(l)
	defer srv.Close()
	base := strings.TrimRight(cb.URL, "/")
	if base == "" {
		base = "http://" + l.Addr().String()
	}
	if method != "GET" && method != "HEAD" {
		t.changed(rawURL, body)
	}
	start := time.Now()
	outs, codes := make([]string, len(urls)), make([]int, len(urls))
	slots := make(chan struct{}, t.atOnce())
	var wg sync.WaitGroup
	for i, x := range urls {
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer func() { <-slots; wg.Done() }()
			u, sent, _ := place(x, body, base+paths[i])
			outs[i], codes[i] = t.fetch(ctx, a, method, u, sent)
		}()
	}
	wg.Wait()
	at := 0
	v := evidence.Verdict{}
	seen := ""
	select {
	case c := <-hit:
		at, seen, v.OK = c.i, c.seen, true
	case <-time.After(callbackWait):
		v.Reason = "the target's server didn't call osm within " + callbackWait.String()
		if cb == (Callback{}) {
			v.Reason += ". osm listened on " + base + ", which only a target running directly on this machine can reach. For any other, the user sets an address with /rules callback"
		}
	case <-ctx.Done():
		v.Reason = "stopped"
	}
	claimed := urls[at]
	if !v.OK {
		claimed = rawURL
	}
	v.Claim = fmt.Sprintf("Server-side request: %s makes the target's server fetch an address of their choice with %s %s", name, method, claimed)
	head := "NOT PROVEN: " + v.Reason
	if v.OK {
		head = "PROVEN: " + v.Claim + "\nThe call came in: " + seen + "\nHow bad it is depends on what that server can reach: say so in the report, and don't probe its inside network unless the program allows it."
	}
	text := head
	if len(urls) == 1 || v.OK {
		text += "\n\n--- the request got\n" + t.Box.Limit(brief(outs[at]), 0)
	} else {
		for i, x := range urls {
			b := []rune(strings.TrimSpace(bodyOf(outs[i])))
			text += fmt.Sprintf("\n\n--- %s got %s\n%s", x, cmp.Or(status(outs[i]), "no answer"), string(b[:min(len(b), listed1)]))
		}
	}
	if v.OK {
		u, sent, _ := place(urls[at], body, base+paths[at])
		t.report(ctx, a, method, u, sent, v.Claim, text)
	}
	return Result{Out: text, Input: in, Ran: true, Exit: codes[at], Took: time.Since(start), Verdict: &v}
}

// changed notes that the target may answer differently now, and what the model put there.
func (t *Tools) changed(rawURL, body string) {
	t.asked = nil
	t.shared().sentMu.Lock()
	t.shared().sent = append(t.shared().sent, rawURL+"\n"+body)
	t.shared().sentMu.Unlock()
}

func Browser() (string, error) {
	for _, b := range []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "brave-browser"} {
		if p, err := exec.LookPath(b); err == nil {
			return p, nil
		}
	}
	return "", errors.New("no Chrome or Chromium is installed. Report it as a lead for the user to check by hand")
}

// xssLadder: payload shapes prove_xss retries by itself when the model's first shape doesn't run, in the same
// parameter the model used. Bounded and ordered: plain contexts first, then context breaks.
var xssLadder = []string{
	"<script>{{osm}}</script>",
	"<img src=x onerror={{osm}}>",
	"<svg onload={{osm}}>",
	"<details open ontoggle={{osm}}>",
	"</script><script>{{osm}}</script>",
	"</script><svg onload={{osm}}>",
	"'\";{{osm}};//",
	"\" onmouseover=\"{{osm}}",
	"' onmouseover='{{osm}}",
}

// ladderURLs puts each ladder payload into the query parameter (or fragment) that held the marker, skipping the
// shape the model already tried. Nil when the marker isn't in a parameter value osm can swap whole.
func ladderURLs(viewURL string) []string {
	u, err := url.Parse(viewURL)
	if err != nil {
		return nil
	}
	q := u.Query()
	key := ""
	for k, vs := range q {
		for _, v := range vs {
			if strings.Contains(v, marker) {
				key = k
			}
		}
	}
	var out []string
	seen := map[string]bool{}
	for _, payload := range xssLadder {
		v := *u
		if key != "" {
			nq := u.Query()
			if strings.Contains(nq.Get(key), payload) {
				continue
			}
			nq.Set(key, payload)
			v.RawQuery = nq.Encode()
		} else if strings.Contains(u.Fragment, marker) {
			if strings.Contains(u.Fragment, payload) {
				continue
			}
			v.Fragment = payload
			v.RawFragment = ""
		} else {
			return nil
		}
		if s := v.String(); !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// proveXSS opens viewURL in a real browser as victim, with a script in place of the marker: in the address itself
// (reflected), or in a request the attacker sends first (stored). The script multiplies two numbers; only a page that ran
// it shows the product.
func (t *Tools) proveXSS(ctx context.Context, victimName, viewURL, attackerName, method, rawURL, body string) Result {
	viewURL, rawURL = tidy.Replace(viewURL), tidy.Replace(rawURL)
	stored := rawURL != ""
	in := "GET " + viewURL + " as " + victimName + ", in a browser"
	if method = strings.ToUpper(method); method == "" {
		method = "POST"
	}
	if stored {
		in = fmt.Sprintf("%s %s as %s\n%s\n\nThis stores a harmless script on the target (it sets one attribute of the page) and stays there.\nosm then opens %s as %s in a browser, to see whether it runs.",
			method, rawURL, attackerName, body, viewURL, victimName)
		if !t.canChange() {
			return Result{Input: in, Blocked: "changes are not allowed", Out: "(not run: this run may not change anything on the target. Report it as a lead for the user to check by hand)"}
		}
		if !headerName.MatchString(method) || attackerName == victimName {
			return t.refuse(in, "the attacker stores it and another account opens the page: name two")
		}
	}
	a, b := number(), number()
	// as short as it gets: many fields take 30 characters
	script, want := fmt.Sprintf("osm=%d*%d", a, b), fmt.Sprint(a*b)
	view, _, inView := place(viewURL, "", script)
	send, sent, inSend := place(rawURL, body, script)
	switch {
	case !stored && inView == 0:
		return t.refuse(in, "put "+marker+" where the script goes, e.g. ?q=<script>"+marker+"</script>, url-encoded around it. For a stored one give attacker, method, inject_url and body too")
	case stored && (inSend == 0 || inView > 0):
		return t.refuse(in, "for a stored script "+marker+" goes in inject_url or body, not in url")
	}
	victim, err := t.login(victimName, view)
	if err != nil {
		return Result{Input: in, Blocked: err.Error(), Out: "(not run: " + err.Error() + ")"}
	}
	var attacker Account
	if stored {
		if attacker, err = t.login(attackerName, send); err != nil {
			return Result{Input: in, Blocked: err.Error(), Out: "(not run: " + err.Error() + ")"}
		}
	}
	chrome, err := Browser()
	if err != nil {
		return t.refuse(in, err.Error())
	}
	name := "prove_xss"
	if stored {
		name = "prove_change" // it asks as that does: each time
	}
	if r, ok := t.allowed(ctx, name, in); !ok {
		return r
	}
	start := time.Now()
	text, refused := "", ""
	if stored {
		t.changed(rawURL, body)
		out, _ := t.fetch(ctx, attacker, method, send, sent)
		if s := status(out); !strings.HasPrefix(s, "2") && !strings.HasPrefix(s, "3") {
			refused = ". The request that should store it got HTTP " + cmp.Or(s, "nothing")
		}
		text = "--- the request that stores it got\n" + excerpt(brief(out), script)
	}
	page, code := t.fetch(ctx, victim, "GET", view, "") // for the evidence, the Caido entry, and a login that needs renewing
	if code != 0 {
		return Result{Input: in, Ran: true, Exit: code, Took: time.Since(start), Out: "NOT PROVEN: the page didn't answer: " + t.Box.Limit(page, 0)}
	}
	text += "\n\n--- the page, as " + victimName + "\n" + excerpt(brief(page), script)
	where, got, left, err := t.browse(ctx, chrome, victim, view)
	ladderTried := 0
	ladderPayload := ""
	if err == nil && got != want && where == origin(view) {
		if stored {
			text += "\n\n--- payload ladder skipped: a stored proof would write to the target again for every shape"
		} else {
			for _, cand := range ladderURLs(viewURL) {
				ladderTried++
				candView, _, _ := place(cand, "", script)
				w2, g2, l2, e2 := t.browse(ctx, chrome, victim, candView)
				if e2 == nil && g2 == want {
					where, got, left, err = w2, g2, l2, e2
					view = candView
					ladderPayload = cand
					break
				}
			}
		}
	}
	v := evidence.Verdict{Claim: "XSS: a script in the address runs for whoever opens GET " + viewURL}
	if stored {
		v.Claim = fmt.Sprintf("Stored XSS: a script %s puts in %s %s runs for %s at GET %s", attackerName, method, rawURL, victimName, viewURL)
	}
	switch {
	case err != nil:
		v.Reason = "the browser failed: " + err.Error()
	case got == want:
		v.OK = true // whatever page it went to after
	case where != origin(view):
		v.Reason = "the browser ended up at " + where + ": a redirect, or a login that isn't accepted"
	default:
		v.Reason = "the page loaded in a browser and the script didn't run" + refused + ". osm doesn't click: one that needs a click is a lead for the user to check by hand"
		if p := strings.ToLower(viewURL + body); strings.Contains(p, "<script") || strings.Contains(p, "%3cscript") {
			v.Reason += ". A <script> that another script puts into the page never runs: try <img src=x onerror={{osm}}>"
		}
		if left != "" {
			v.Reason += ". The page then wanted to go to " + left + ": the app may keep its login in the browser's storage, where osm can only give it a bearer token that it reads by a name with token or jwt in it"
		}
		if strings.Contains(page, script) {
			v.Reason += ". It is in the page as sent, so look at what surrounds it, and at Content-Security-Policy"
		}
	}
	head := "NOT PROVEN: " + v.Reason
	if ladderTried > 0 && !v.OK {
		head += fmt.Sprintf(" osm also retried %d payload shapes by itself in the same parameter; none ran.", ladderTried)
	}
	if v.OK {
		head = fmt.Sprintf("PROVEN: %s\nThe browser ran %s and got %s.", v.Claim, script, got)
		if ladderPayload != "" {
			head += "\nThe model's first payload didn't run; osm's payload ladder proved it with: " + ladderPayload
		}
		if stored {
			head += " The script is still stored: tell the user where, so they can remove it."
			t.report(ctx, attacker, method, send, sent, v.Claim, head+"\n\n"+text)
		} else {
			t.report(ctx, victim, "GET", view, "", v.Claim, head+"\n\n"+text)
		}
	}
	return Result{Out: t.maskLogins(head + "\n\n" + strings.TrimSpace(text)), Input: in, Ran: true, Took: time.Since(start), Verdict: &v}
}

func origin(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	host := strings.ToLower(u.Host)
	if p := map[string]string{"http": ":80", "https": ":443"}[u.Scheme]; strings.HasSuffix(host, p) {
		host = strings.TrimSuffix(host, p)
	}
	return u.Scheme + "://" + host
}

// browserLogin splits request headers into those the browser adds and the cookies it holds.
func browserLogin(from ...map[string]string) (headers map[string]string, cookies [][2]string) {
	headers, cookies = map[string]string{}, [][2]string{}
	for _, m := range from {
		for k, v := range m {
			if !strings.EqualFold(k, "cookie") {
				headers[k] = v
				continue
			}
			for _, c := range strings.Split(v, ";") {
				if n, val, ok := strings.Cut(strings.TrimSpace(c), "="); ok {
					cookies = append(cookies, [2]string{n, val})
				}
			}
		}
	}
	return headers, cookies
}

// browse opens a page in the jail and says where it ended up, what its scripts set, and where it then wanted to go.
// shortcut: like fetch, the login is in a command line other local users can see while it runs.
func (t *Tools) browse(ctx context.Context, chrome string, a Account, rawURL string) (where, got, left string, err error) {
	a, _ = t.current(a)
	headers, cookies := browserLogin(t.Extra.Headers, a.Headers)
	h, _ := json.Marshal(headers)
	c, _ := json.Marshal(cookies)
	t.pace(ctx)
	box := t.box()
	box.Timeout = 60 * time.Second
	out, _ := box.Run(ctx, "python3", "-I", "-c", browserPy, chrome, rawURL, origin(rawURL), string(h), string(c), "null")
	for _, l := range strings.Split(out, "\n") {
		if j, ok := strings.CutPrefix(l, "osm-saw "); ok {
			var r [3]string
			if json.Unmarshal([]byte(j), &r) == nil {
				return r[0], r[1], r[2], nil
			}
		}
	}
	return "", "", "", fmt.Errorf("%.300s", t.maskLogins(out))
}
