package tools

import (
	"context"
	"encoding/json"
	"maps"
	"net/url"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// A login that expires ends a long hunt: every answer turns into "log in", which reads like "refused". An account can
// name a command of the user's that prints a new login header, or store the login itself for osm to replay; either
// way osm renews it when the target asks for a login, at most every few minutes, and the model never sees a secret.

const renewEvery = 5 * time.Minute // an app may answer 401 for what an account isn't allowed: don't log in each time

// relogin is one account's renewed login.
type relogin struct {
	headers map[string]string
	at      time.Time
	n       int // how often it was renewed
}

var (
	toLoginRE = regexp.MustCompile(`(?im)^location:.*(log-?in|sign-?in|sso|/auth)`)
	expiredRE = regexp.MustCompile(`(?i)(session|token|login) (has )?expired|please log ?in again`)
)

// loggedOut: the answer asks for a login. A bare 403 is a refusal, not an expiry, unless it says so.
func loggedOut(out string) bool {
	st := status(out)
	head, _, _ := strings.Cut(out, "\r\n\r\n")
	return st == "401" || strings.HasPrefix(st, "3") && toLoginRE.MatchString(head) ||
		st == "403" && expiredRE.MatchString(bodyOf(out))
}

// current: a with its newest login, and which one that is.
func (t *Tools) current(a Account) (Account, int) {
	t.shared().loginMu.Lock()
	defer t.shared().loginMu.Unlock()
	r := t.shared().fresh[a.name]
	if a.name != "" && r.headers != nil {
		a.Headers = r.headers
	}
	return a, r.n
}

// renew gets a new login for a, whose nth one was refused; true when there is a newer one to try. Parallel requests that
// were refused together log in once, and a failed login is not retried for renewEvery.
func (t *Tools) renew(ctx context.Context, a Account, n int) bool {
	s := t.shared()
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	r := s.fresh[a.name]
	if r.n > n {
		return true
	}
	if time.Since(r.at) < renewEvery {
		return false
	}
	if s.fresh == nil {
		s.fresh = map[string]relogin{}
	}
	r.at = time.Now()
	s.fresh[a.name] = r // also when it fails
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	hs := maps.Clone(a.Headers)
	got := false
	if a.Login != nil {
		got = t.replayLogin(ctx, a, hs)
	} else {
		cmd := exec.CommandContext(ctx, "bash", "-c", a.Renew) // on the host, as the user's hooks: it is theirs, not the model's
		cmd.WaitDelay = time.Second
		out, err := cmd.Output()
		if err != nil {
			return false
		}
		for _, l := range strings.Split(string(out), "\n") {
			k, v, _ := strings.Cut(l, ":")
			k, v = strings.TrimSpace(k), strings.TrimSpace(v)
			if CheckHeader(k, v) != nil {
				continue
			}
			setHeader(hs, k, v)
			got = true
		}
	}
	if got {
		r.headers, r.n = hs, r.n+1
		s.fresh[a.name] = r
	}
	return got
}

// setHeader sets k in hs, whatever case it had.
func setHeader(hs map[string]string, k, v string) {
	for old := range hs { // cookie and Cookie are one header
		if strings.EqualFold(old, k) {
			delete(hs, old)
		}
	}
	hs[k] = v
}

// replayLogin posts the account's stored login inside the jail and puts the new token or cookies into hs. The
// credentials travel in that one request only: nothing is recorded, observed or shown to the model, and the
// address must sit in the hunt's scope and the account's, like every other use of its login.
func (t *Tools) replayLogin(ctx context.Context, a Account, hs map[string]string) bool {
	l := a.Login
	if err := t.Scope.CheckURL(l.URL); err != nil {
		return false
	}
	if a.Scope != "" {
		if _, err := t.login(a.name, l.URL); err != nil {
			return false
		}
	}
	body := loginBody(l)
	t.pace(ctx)
	argv := append([]string{"curl", "-q", "-sS", "-g", "-i", "-m", "20"}, t.programHeaders()...)
	argv = append(argv, "-X", "POST", "-H", "Content-Type: "+bodyType(body), "--data-raw", body, "--url", l.URL)
	cmd := t.box().command(ctx, argv...)
	out := Capped{}
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil && cmd.ProcessState == nil {
		return false
	}
	return applyLoginAnswer(l, strings.TrimSpace(out.String()), hs)
}

// applyLoginAnswer puts a login answer's token or cookies into hs; false when it holds neither.
func applyLoginAnswer(l *Login, answer string, hs map[string]string) bool {
	if st := status(answer); !strings.HasPrefix(st, "2") && !strings.HasPrefix(st, "3") {
		return false
	}
	if l.Token == "" { // the cookies it set are the new login
		var cookies []string
		head, _, _ := strings.Cut(strings.ReplaceAll(answer, "\r\n", "\n"), "\n\n")
		for _, line := range strings.Split(head, "\n") {
			k, v, _ := strings.Cut(line, ":")
			if strings.EqualFold(strings.TrimSpace(k), "set-cookie") {
				if pair, _, _ := strings.Cut(strings.TrimSpace(v), ";"); strings.Contains(pair, "=") {
					cookies = append(cookies, pair)
				}
			}
		}
		if len(cookies) == 0 {
			return false
		}
		setHeader(hs, "Cookie", strings.Join(cookies, "; "))
		return CheckHeader("Cookie", hs["Cookie"]) == nil
	}
	var doc any
	if json.Unmarshal([]byte(bodyOf(answer)), &doc) != nil {
		return false
	}
	for _, field := range strings.Split(l.Token, ".") {
		m, ok := doc.(map[string]any)
		if !ok {
			return false
		}
		doc = m[field]
	}
	token, ok := doc.(string)
	if !ok || token == "" {
		return false
	}
	header, value := l.Header, l.Value
	if header == "" {
		header = "Authorization"
	}
	if value == "" {
		value = "Bearer {{token}}"
	}
	value = strings.ReplaceAll(value, "{{token}}", token)
	if CheckHeader(header, value) != nil {
		return false
	}
	setHeader(hs, header, value)
	return true
}

// loginBody fills {{user}} and {{pass}}, escaped for the body they land in.
func loginBody(l *Login) string {
	esc := url.QueryEscape
	if bodyType(l.Body) == "application/json" {
		esc = func(s string) string { return strings.Trim(strconv.Quote(s), `"`) }
	}
	return strings.NewReplacer("{{user}}", esc(l.User), "{{pass}}", esc(l.Pass)).Replace(l.Body)
}

// logins: {account, header, value} of every login osm has or had, stored passwords included, so all of it is masked.
func (t *Tools) logins() (out [][3]string) {
	t.shared().loginMu.Lock()
	defer t.shared().loginMu.Unlock()
	for _, n := range t.accountNames() {
		for k, v := range t.Extra.Accounts[n].Headers {
			out = append(out, [3]string{n, k, v})
		}
		if l := t.Extra.Accounts[n].Login; l != nil && l.Pass != "" {
			out = append(out, [3]string{n, "password", l.Pass})
		}
		for k, v := range t.shared().fresh[n].headers {
			out = append(out, [3]string{n, k, v})
		}
	}
	return out
}
