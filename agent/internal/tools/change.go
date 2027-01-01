package tools

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"osm/internal/evidence"
)

// prove_change: the one proof that changes something on the target. attacker writes a value only osm knows into owner's
// field, the owner's own page shows whether it got there, and the owner's old value is put back.

const marker = "{{osm}}" // where the new value goes in the body

var (
	// fields and addresses that lock someone out, move money or can't be undone. Matched anywhere in a name: fails closed
	riskyRE    = regexp.MustCompile(`(?i)mail|user_?name|login|phone|mobile|passw|pwd|secret|token|otp|role|admin|permission|status|price|amount|quantity|balance`)
	riskyURLRE = regexp.MustCompile(`(?i)delete|remove|destroy|cancel|close|disable|deactivate|transfer|pay|refund|withdraw|checkout|log-?out|reset|send|invite`)
	// other words for a change in an address: /cards/2/toggle-freeze, /updateLimit; not /settings or /updates
	changeURLRE = regexp.MustCompile(`(^|[^a-zA-Z])(?i:toggle|freeze|unfreeze|update|edit|modify|change|set|replace|approve|reject|block|unblock|lock|unlock|enable|activate|assign|revoke|grant|merge|publish|archive|verify)([^a-z]|$)`)
	mutationRE  = regexp.MustCompile(`^\s*(\{\s*("\w+"\s*:\s*("[^"]*"|\{[^{}]*\}|null)\s*,\s*)*"query"\s*:\s*")?(\s|\\n)*mutation\b`)
)

// writes: a request that by its method, address or body changes something. A POST that only might (a login, a search, a
// new object of one's own) is not one: without those little can be tested.
func writes(method, rawURL, body string) bool {
	switch method {
	case "GET", "HEAD", "OPTIONS":
		return false
	case "POST":
		path := rawURL
		if u, err := url.Parse(rawURL); err == nil {
			path = u.RequestURI()
		}
		return riskyURLRE.MatchString(path) || changeURLRE.MatchString(path) || mutationRE.MatchString(body)
	}
	return true
}

const (
	curlFlags = `\s-[0-9#aBfgGiIjJlkLMnNOpqRsSvZ]*` // short flags without a value, before the one that counts: -sXPUT
	changing  = `(?:post|put|patch|delete)`
)

var (
	// one curl and the like in a shell command, up to where its part of the command ends
	fetchRE   = regexp.MustCompile("\\b(curl|ffuf|wfuzz|wget|sqlmap)(\\s(?:[^|;&\\n)\"'`\\\\]|\"(?:[^\"\\\\]|\\\\(?s:.))*\"|'[^']*'|\\\\(?s:.))*)")
	methodRE  = regexp.MustCompile(`(?:` + curlFlags + `X\s*|\s--(?:request|method)[=\s]\s*)["']?([^\s"']+)`)
	bodyRE    = regexp.MustCompile(curlFlags + `[dFT]|\s--(?:data|form|json|upload-file|post-data|post-file|body-data|body-file)`)
	asQueryRE = regexp.MustCompile(curlFlags + `G|\s--get\b`) // -G puts -d in the address
	shortRE   = regexp.MustCompile(`\s-[a-zA-Z]\S*`)
	// the same in a script's own words
	scriptSendRE = regexp.MustCompile(`(?i)\.` + changing + `\(|\bmethod["']?\s*[=:]\s*["']` + changing + `\b|\brequest\(\s*["']` + changing +
		`\b|\b(?:Request|urlopen)\([^\n]*\bdata\s*=`)
	socketRE = regexp.MustCompile(`(?i)\b(?:nc|ncat|socat|telnet|openssl|socket)\b|/dev/tcp/`) // and what goes through one:
	rawRE    = regexp.MustCompile(`(?i)\b` + changing + `\s+\S+\s+HTTP/`)
)

// shellWrites: a command that by its text sends anything but GET, HEAD or OPTIONS. A method in a variable counts as one.
// shortcut: reads the command's text only, so a script in a file or an odd spelling gets through; only a proxy would see those.
func shellWrites(command string) bool {
	if clientRE.MatchString(command) && scriptSendRE.MatchString(command) || socketRE.MatchString(command) && rawRE.MatchString(command) {
		return true
	}
	for _, m := range fetchRE.FindAllStringSubmatch(command, -1) {
		flags := m[2]
		if m[1] == "wget" || m[1] == "sqlmap" { // their -d, -T and -X mean something else
			flags = shortRE.ReplaceAllString(flags, " ")
		}
		methods := methodRE.FindAllStringSubmatch(flags, -1)
		for _, x := range methods {
			if writes(strings.ToUpper(x[1]), "", "") || strings.EqualFold(x[1], "POST") {
				return true
			}
		}
		if len(methods) == 0 && bodyRE.MatchString(flags) && !asQueryRE.MatchString(flags) {
			return true
		}
	}
	return false
}

// ShellWrites: a shell command that visibly sends a change while there are test accounts, so on a hunt. A CTF has none.
func (t *Tools) ShellWrites(tool, input string) bool {
	return (tool == "run_shell" || tool == "job_start") && t.Extra != nil && len(t.Extra.Accounts) > 0 && shellWrites(input)
}

// canChange: a call may only change the target when the user is asked, or allowed it for a one-shot run.
func (t *Tools) canChange() bool { return !t.Plan && (t.Ask != nil || t.AllowChanges) }

func (t *Tools) changeSchema() string {
	return `{"type": "function", "function": {"name": "prove_change", "description": "Prove that attacker can change owner's data: osm sends your write as attacker with a value only it knows, reads read_url as owner, and puts the old value back. The user is asked each time. Do not try such a write with request_as first: nobody would undo it. Only for a harmless text field, such as a nickname or a note; never for email, phone, password, role, status or money. A write bug only counts once this says PROVEN.", "parameters": {"type": "object", "properties": {"owner": {"type": "string"}, "attacker": {"type": "string"}, "read_url": {"type": "string", "description": "GET as owner: JSON that shows the field and the owner's private data"}, "field": {"type": "string", "description": "where the value is in that JSON, e.g. profile.nickname or items.0.note"}, "method": {"type": "string", "description": "PUT, PATCH or POST"}, "url": {"type": "string"}, "body": {"type": "string", "description": "JSON or form-encoded, with {{osm}} as the field's new value. Other fields: exactly as the owner has them now"}}, "required": ["owner", "attacker", "read_url", "field", "method", "url", "body"]}}}`
}

// leaves: every single value in v by its path, "a.0.b".
func leaves(v any, path string, out map[string]string) map[string]string {
	switch x := v.(type) {
	case map[string]any:
		for k, y := range x {
			leaves(y, strings.TrimPrefix(path+"."+k, "."), out)
		}
	case []any:
		for i, y := range x {
			leaves(y, strings.TrimPrefix(path+"."+strconv.Itoa(i), "."), out)
		}
	default:
		out[path] = fmt.Sprint(x)
	}
	return out
}

// plainName: display_name and displayName are one field.
func plainName(s string) string {
	return strings.ToLower(strings.NewReplacer("_", "", "-", "").Replace(s))
}

func last(path string) string { return path[strings.LastIndex(path, ".")+1:] }

// field finds the text at path in a JSON answer, and the object it belongs to: the innermost list entry around it, or
// the whole answer. A list holds other people's entries too, so only that entry says whose the field is.
func field(out, path string) (text string, object any, err error) {
	d := json.NewDecoder(strings.NewReader(bodyOf(out)))
	d.UseNumber() // 1e21 is not an id
	var v any
	if d.Decode(&v) != nil {
		return "", nil, errors.New("the answer isn't JSON")
	}
	object = v
	for _, k := range strings.Split(path, ".") {
		switch x := v.(type) {
		case map[string]any:
			v = x[k]
		case []any:
			i, err := strconv.Atoi(k)
			if err != nil || i < 0 || i >= len(x) {
				return "", nil, fmt.Errorf("no %s in the answer", path)
			}
			v, object = x[i], x[i]
		default:
			return "", nil, fmt.Errorf("no %s in the answer", path)
		}
	}
	s, ok := v.(string)
	if !ok {
		return "", nil, fmt.Errorf("%s isn't a text field in the answer", path)
	}
	return s, object, nil
}

func holds(object any, values []string) bool {
	for _, v := range leaves(object, "", map[string]string{}) {
		if leaked(values, v) != "" {
			return true
		}
	}
	return false
}

// bodyFields: the body's values by path. JSON, or a form.
func bodyFields(body string) (map[string]string, bool, error) {
	if b := strings.TrimSpace(body); strings.HasPrefix(b, "{") {
		d := json.NewDecoder(strings.NewReader(b))
		d.UseNumber()
		var v map[string]any
		if d.Decode(&v) != nil || d.More() {
			return nil, true, errors.New("the body isn't valid JSON")
		}
		return leaves(v, "", map[string]string{}), true, nil
	}
	q, err := url.ParseQuery(body)
	if err != nil {
		return nil, false, errors.New("the body is neither JSON nor a form")
	}
	out := map[string]string{}
	for k, vs := range q {
		if len(vs) > 1 {
			return nil, false, fmt.Errorf("the body sets %s twice", k)
		}
		out[k] = vs[0]
	}
	return out, false, nil
}

// fill puts value where the marker is.
func fill(body, value string, isJSON bool) string {
	if !isJSON {
		return strings.ReplaceAll(strings.ReplaceAll(body, url.QueryEscape(marker), marker), marker, url.QueryEscape(value))
	}
	b, _ := json.Marshal(value)
	return strings.ReplaceAll(body, marker, string(b[1:len(b)-1]))
}

// checkWrite: why this write must not be sent, whatever the target answers; nil when it may.
func checkWrite(method, rawURL, path string, fields map[string]string) error {
	if !slices.Contains([]string{"PUT", "PATCH", "POST"}, method) {
		return fmt.Errorf("%s can't be undone or isn't a change: only PUT, PATCH and POST. Report it as a lead for the user to check by hand", method)
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return err
	}
	where, _ := url.QueryUnescape(u.Path + "?" + u.RawQuery)
	if m := riskyRE.FindString(where) + riskyURLRE.FindString(where); m != "" || where == "" {
		return fmt.Errorf("the address has %q in it: osm doesn't change what locks someone out, moves money or can't be undone. Report it as a lead for the user to check by hand", m)
	}
	marked := 0
	for k, v := range fields {
		if riskyRE.MatchString(k) {
			return fmt.Errorf("the body sets %s: osm never changes such a field. Use a harmless text field, or report it as a lead", k)
		}
		if v == marker {
			marked++
			if plainName(last(k)) != plainName(last(path)) {
				return fmt.Errorf("the body changes %s but field is %s: watch the one you change, or a change goes unseen and isn't put back", k, path)
			}
		} else if strings.Contains(v+k, marker) {
			return fmt.Errorf("%s must be the whole value of one field", marker)
		}
	}
	if riskyRE.MatchString(path) {
		return fmt.Errorf("osm never changes a field like %s. Use a harmless text field, or report it as a lead", path)
	}
	if marked != 1 {
		return fmt.Errorf("the body needs %s as the value of exactly one field", marker)
	}
	return nil
}

// kept: the body's other fields must be as the owner has them, or putting the old value back would not undo the write.
func kept(fields map[string]string, object any, readURL string) error {
	have := leaves(object, "", map[string]string{})
	for k, v := range fields {
		if v == marker {
			continue
		}
		named, same, anywhere := false, false, strings.Contains(readURL, v) && v != ""
		for p, w := range have {
			if last(p) == last(k) {
				named, same = true, same || v == w
			}
			anywhere = anywhere || v == w
		}
		if named && !same || !named && !anywhere {
			return fmt.Errorf("the body also sets %s to something the owner doesn't have there now, which osm couldn't undo. Leave it out, or send the owner's present value", k)
		}
	}
	return nil
}

func (t *Tools) proveChange(ctx context.Context, ownerName, attackerName, readURL, path, method, rawURL, body string) Result {
	method = strings.ToUpper(method)
	in := fmt.Sprintf("%s %s as %s\n%s\n\nThis changes %s's %s (read at GET %s) to a value osm makes up.\nosm then sends the same request as %s with the old value, to put it back.",
		method, rawURL, attackerName, body, ownerName, path, readURL, ownerName)
	refuse := func(why string) Result { return Result{Input: in, Out: "(not run: " + why + ")"} }
	if !t.canChange() {
		return Result{Input: in, Blocked: "changes are not allowed", Out: "(not run: this run may not change anything on the target. Report it as a lead for the user to check by hand)"}
	}
	var who [2]Account
	for i, n := range []string{ownerName, attackerName} {
		for _, u := range []string{readURL, rawURL} {
			a, err := t.login(n, u)
			if err != nil {
				return Result{Input: in, Blocked: err.Error(), Out: "(not run: " + err.Error() + ")"}
			}
			who[i] = a
		}
	}
	owner, attacker := who[0], who[1]
	if ownerName == anonymous {
		return refuse("owner must be an account")
	}
	if ownerName == attackerName || maps.Equal(owner.Headers, attacker.Headers) {
		return refuse("owner and attacker are the same login")
	}
	fields, isJSON, err := bodyFields(body)
	if err == nil {
		err = checkWrite(method, rawURL, path, fields)
	}
	if err == nil { // what will be sent, read again: a marker written as \u007b would never be replaced, nor put back
		probe, _, e := bodyFields(fill(body, "osm-probe", isJSON))
		n := 0
		for _, v := range probe {
			if v == "osm-probe" {
				n++
			}
		}
		if e != nil || n != 1 || strings.Count(fill(body, "osm-probe", isJSON), "osm-probe") != 1 {
			err = fmt.Errorf("write %s plainly in the body, once", marker)
		}
	}
	if err != nil {
		return refuse(err.Error())
	}
	values := t.usable(owner, readURL)
	if len(values) == 0 {
		return refuse("no private value of " + ownerName + " that osm could know the data by. Ask the user to run: /accounts private " + ownerName + " VALUE")
	}

	// the owner's page first: is this theirs, and what is there now
	start := time.Now()
	read := func(ctx context.Context) (string, any, error) {
		out, code := t.fetchRaw(ctx, owner, "GET", readURL, "")
		if code != 0 || !strings.HasPrefix(status(out), "2") {
			return "", nil, fmt.Errorf("GET %s as %s failed (HTTP %s)", readURL, ownerName, status(out))
		}
		return field(out, path)
	}
	old, object, err := read(ctx)
	switch {
	case err != nil:
		return refuse(err.Error())
	case !holds(object, values):
		return refuse("nothing private to " + ownerName + " is beside " + path + ", so it may not be " + ownerName + "'s. Use an address whose answer shows both")
	case holds(object, attacker.Private):
		return refuse(path + " sits beside " + attackerName + "'s own private data too, so it may be " + attackerName + "'s to change")
	case old == "":
		return refuse(path + " is empty now, and many apps refuse an empty value, so it might not be put back. Use a field that has text")
	}
	if err := kept(fields, object, readURL); err != nil {
		return refuse(err.Error())
	}
	if r, ok := t.allowed(ctx, "prove_change", in); !ok {
		return r
	}

	b := make([]byte, 6)
	rand.Read(b)
	value := "osm-" + hex.EncodeToString(b)
	t.asked = nil // it may change what they answer
	t.shared().sentMu.Lock()
	t.shared().sent = append(t.shared().sent, rawURL+"\n"+body)
	t.shared().sentMu.Unlock()
	if ctx.Err() != nil {
		return refuse("stopped")
	}
	// from here on nothing stops it: a write that isn't undone is worse than a late Esc. Each request has its own limit.
	ctx = context.WithoutCancel(ctx)
	sent, _ := t.fetchRaw(ctx, attacker, method, rawURL, fill(body, value, isJSON))
	now, after, err := read(ctx) // even when the write looks refused: the owner's page decides
	v := evidence.Verdict{Claim: fmt.Sprintf("IDOR: %s can change %s's %s with %s %s", attackerName, ownerName, path, method, rawURL)}
	if attackerName == anonymous {
		v.Claim = fmt.Sprintf("Missing login check: anyone can change %s's %s with %s %s", ownerName, path, method, rawURL)
	}
	switch {
	case err != nil:
		v.Reason = "after the write, " + err.Error()
	case now == old:
		v.Reason = fmt.Sprintf("%s's %s didn't change (the write got HTTP %s)", ownerName, path, status(sent))
		if strings.HasPrefix(status(sent), "2") {
			v.Reason += ". It may have changed something of " + attackerName + "'s own to " + value
		}
	case now != value:
		v.Reason = fmt.Sprintf("%s's %s changed, but not to the value osm sent", ownerName, path)
	case !holds(after, values):
		v.Reason = path + " is another object now (a new entry, not a change of " + ownerName + "'s)"
	default:
		v.OK = true
	}

	restored := "Nothing to put back: " + ownerName + "'s " + path + " is as it was."
	if err != nil || now != old {
		back, _ := t.fetchRaw(ctx, owner, method, rawURL, fill(body, old, isJSON))
		restored = "Put back: " + ownerName + "'s " + path + " has its old value again."
		if again, _, err := read(ctx); err != nil || again != old {
			if err != nil {
				again = "unknown: " + err.Error()
			}
			note := fmt.Sprintf("NOT PUT BACK (HTTP %s): %s's %s at GET %s was %q and is now %q. Set it back by hand.", status(back), ownerName, path, readURL, old, again)
			restored = note
			if v.OK {
				v.Claim += ". " + note
			} else {
				v.Reason += ". " + note
			}
		}
	}
	head := "NOT PROVEN: " + v.Reason
	if v.OK {
		head = "PROVEN: " + v.Claim + chainNote(v.Claim)
	}
	out := head + "\n" + restored
	if strings.HasPrefix(restored, "NOT") {
		out = restored + "\n" + head
	}
	out += fmt.Sprintf("\n\nas %s, before: %s = %q\nas %s: %s %s with %s = %q -> HTTP %s\nas %s, after: %s = %q",
		ownerName, path, old, attackerName, method, rawURL, path, value, status(sent), ownerName, path, now)
	v.Claim, v.Reason = t.maskLogins(v.Claim), t.maskLogins(v.Reason)
	if v.OK {
		t.report(ctx, attacker, method, rawURL, fill(body, value, isJSON), v.Claim, t.maskLogins(out))
	}
	return Result{Out: t.Box.Limit(t.maskLogins(out), 0), Input: in, Ran: true, Took: time.Since(start), Verdict: &v}
}
