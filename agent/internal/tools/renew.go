package tools

import (
	"context"
	"maps"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// A login that expires ends a long hunt: every answer turns into "log in", which reads like "refused". An account can
// name a command of the user's that prints a new login header; osm runs it when the target asks for a login.

const renewEvery = 5 * time.Minute // an app may answer 401 for what an account isn't allowed: don't log in each time

// relogin is one account's renewed login.
type relogin struct {
	headers map[string]string
	at      time.Time
	n       int // how often it was renewed
}

var toLoginRE = regexp.MustCompile(`(?im)^location:.*(log-?in|sign-?in|sso|/auth)`)

// loggedOut: the answer asks for a login.
func loggedOut(out string) bool {
	st := status(out)
	head, _, _ := strings.Cut(out, "\r\n\r\n")
	return st == "401" || strings.HasPrefix(st, "3") && toLoginRE.MatchString(head)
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
// were refused together log in once.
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
	cmd := exec.CommandContext(ctx, "bash", "-c", a.Renew) // on the host, as the user's hooks: it is theirs, not the model's
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	if err != nil {
		return false
	}
	hs := maps.Clone(a.Headers)
	got := false
	for _, l := range strings.Split(string(out), "\n") {
		k, v, _ := strings.Cut(l, ":")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if CheckHeader(k, v) != nil {
			continue
		}
		for old := range hs { // cookie and Cookie are one header
			if strings.EqualFold(old, k) {
				delete(hs, old)
			}
		}
		hs[k], got = v, true
	}
	if got {
		r.headers, r.n = hs, r.n+1
		s.fresh[a.name] = r
	}
	return got
}

// logins: {account, header, value} of every login osm has or had.
func (t *Tools) logins() (out [][3]string) {
	t.shared().loginMu.Lock()
	defer t.shared().loginMu.Unlock()
	for _, n := range t.accountNames() {
		for k, v := range t.Extra.Accounts[n].Headers {
			out = append(out, [3]string{n, k, v})
		}
		for k, v := range t.shared().fresh[n].headers {
			out = append(out, [3]string{n, k, v})
		}
	}
	return out
}
