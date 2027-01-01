// Package scope checks every host a tool call would contact against an allowlist, before it runs.
//
// Hosts are found in: URLs anywhere in a command, and the targets of network tools (curl, wget, nc, ping, ssh,
// nmap, ...), including inside $(...), `...`, bash -c, eval and wrappers like timeout/env. IPs are compared in every
// form inet_aton accepts (2130706433, 0x7f000001, 0177.0.0.1, 127.1) and IPv4-mapped IPv6. Hostnames must be on
// the allowlist by name: no DNS lookup, so no rebinding window between check and use.
//
// This reads text, so hosts hidden in variables ($H), code (python sockets) or an unknown tool's flags are not seen.
// It gives the model a clear reason early; the network sandbox's firewall (tools/netjail.go) is what enforces the scope.
package scope

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Scope struct {
	nets  []netip.Prefix
	names map[string]bool
	wild  []string // ".acme.com" for *.acme.com: every name under it, not acme.com itself
	not   *Scope   // "!" entries: out, whatever else allows them
	list  string
}

// Loopback: nothing but this machine is allowed.
func (s Scope) Loopback() bool { return s.Only(func(netip.Prefix) bool { return false }) }

// Only: nothing but this machine and networks that are ok is allowed.
func (s Scope) Only(ok func(netip.Prefix) bool) bool {
	for n := range s.names {
		if n != "localhost" {
			return false
		}
	}
	for _, n := range s.nets {
		if (!n.Addr().IsLoopback() || n.Addr().Is4() && n.Bits() < 8 || n.Addr().Is6() && n.Bits() < 128) && !ok(n) {
			return false
		}
	}
	return len(s.wild) == 0 && len(s.names)+len(s.nets) > 0
}

var nameRE = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]*)(\.[a-z0-9_-]+)*$`)

// Parse reads a comma-separated allowlist of CIDRs, IPs, hostnames and *.domains, e.g. "127.0.0.0/8,::1,localhost".
// An entry with ! in front is excluded: "*.acme.com,!blog.acme.com".
func Parse(list string) (Scope, error) {
	s := Scope{names: map[string]bool{}, list: list}
	for _, e := range strings.Split(list, ",") {
		e = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(e), "."))
		if e == "" {
			continue
		}
		if out, ok := strings.CutPrefix(e, "!"); ok {
			n, err := Parse(out)
			if err != nil || n.not != nil {
				return s, fmt.Errorf("scope: bad entry %q", e)
			}
			if s.not == nil {
				s.not = &Scope{names: map[string]bool{}}
			}
			s.not.nets, s.not.wild = append(s.not.nets, n.nets...), append(s.not.wild, n.wild...)
			maps.Copy(s.not.names, n.names)
		} else if d, ok := strings.CutPrefix(e, "*."); ok && nameRE.MatchString(d) && strings.Contains(d, ".") && !isDigits(d[strings.LastIndex(d, ".")+1:]) {
			s.wild = append(s.wild, "."+d)
		} else if p, err := netip.ParsePrefix(e); err == nil {
			s.nets = append(s.nets, p.Masked())
		} else if a, err := netip.ParseAddr(e); err == nil {
			s.nets = append(s.nets, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
		} else if nameRE.MatchString(e) && strings.ContainsAny(e, "abcdefghijklmnopqrstuvwxyz") {
			s.names[e] = true
		} else {
			return s, fmt.Errorf("scope: bad entry %q", e)
		}
	}
	if len(s.nets) == 0 && len(s.names) == 0 && len(s.wild) == 0 {
		return s, errors.New("scope: empty allowlist")
	}
	return s, nil
}

func (s Scope) String() string { return s.list }

// Wild: it has *.domain entries.
func (s Scope) Wild() bool { return len(s.wild) > 0 }

// hasName: h (lower case) is an allowed name, or under an allowed domain.
func (s Scope) hasName(h string) bool {
	local := h == "localhost" && s.hasAddr(netip.AddrFrom4([4]byte{127, 0, 0, 1})) // the same machine
	return (s.names[h] || s.under(h) || local) && (s.not == nil || !s.not.hasName(h))
}

func (s Scope) under(h string) bool {
	return slices.ContainsFunc(s.wild, func(d string) bool { return len(h) > len(d) && strings.HasSuffix(h, d) })
}

func (s Scope) hasAddr(a netip.Addr) bool {
	in := func(p netip.Prefix) bool { return p.Contains(a) }
	return slices.ContainsFunc(s.nets, in) && (s.not == nil || !slices.ContainsFunc(s.not.nets, in))
}

// Excluded: the addresses that are out although a wider entry holds them.
func (s Scope) Excluded() []netip.Prefix {
	if s.not == nil {
		return nil
	}
	return s.not.nets
}

var hostRE = regexp.MustCompile(`(?i)[a-z0-9_](?:[a-z0-9_-]*\.)+[a-z][a-z0-9-]*`)

// NamesIn: the names in text that only a *.domain entry allows. Nothing lists those, so the jail learns them from what
// is run and what came back.
func (s Scope) NamesIn(text string) (out []string) {
	if len(s.wild) == 0 {
		return nil
	}
	seen := map[string]bool{}
	for _, h := range hostRE.FindAllString(text, -1) {
		if h = strings.ToLower(h); !seen[h] && !s.names[h] && s.hasName(h) {
			seen[h], out = true, append(out, h)
		}
	}
	return out
}

var (
	foundMu sync.Mutex
	found   = map[string]lookup{} // every command would look all names up again
	resolve = net.DefaultResolver.LookupNetIP
)

type lookup struct {
	until time.Time
	addrs []netip.Addr
}

// inside: an address of this machine or its network. A program's DNS must not lead the agent there.
func inside(a netip.Addr) bool {
	return !a.IsGlobalUnicast() || a.IsPrivate() || netip.MustParsePrefix("100.64.0.0/10").Contains(a)
}

// lookUp resolves names, up to 20 at a time, and remembers the answers for 5 minutes.
func (s Scope) lookUp(ctx context.Context, names []string) (nets []netip.Prefix, hosts string) {
	var wg sync.WaitGroup
	slots := make(chan struct{}, 20)
	got := make([][]netip.Addr, len(names))
	for i, n := range names {
		foundMu.Lock()
		l, ok := found[n]
		foundMu.Unlock()
		if ok && time.Now().Before(l.until) {
			got[i] = l.addrs
			continue
		}
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer func() { <-slots; wg.Done() }()
			if ctx.Err() != nil {
				return // never asked
			}
			keep := 5 * time.Minute
			as, err := resolve(ctx, "ip", n)
			switch {
			case err != nil && s.names[n] && ctx.Err() != context.Canceled:
				keep = time.Minute // a dead host must not hold up every command; the user may just be adding it to /etc/hosts
			case err != nil && ctx.Err() != nil:
				return // no answer yet is not "no such name"
			}
			for _, a := range as {
				got[i] = append(got[i], a.Unmap().WithZone(""))
			}
			foundMu.Lock()
			found[n] = lookup{time.Now().Add(keep), got[i]}
			foundMu.Unlock()
		}()
	}
	wg.Wait()
	for i, n := range names {
		for _, a := range got[i] {
			if inside(a) && !s.names[n] && !s.hasAddr(a) || slices.ContainsFunc(s.Excluded(), func(p netip.Prefix) bool { return p.Contains(a) }) {
				continue
			}
			nets, hosts = append(nets, netip.PrefixFrom(a, a.BitLen())), hosts+a.String()+" "+n+"\n"
		}
	}
	return nets, hosts
}

// Resolve gives the addresses the scope covers, and /etc/hosts lines for its names, looked up now (5 s at most). seen:
// names under its *.domain entries to include. A name that doesn't resolve is left out: nothing can reach it.
func (s Scope) Resolve(ctx context.Context, seen ...string) (nets []netip.Prefix, hosts string) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var names []string
	for n := range s.names {
		if s.hasName(n) { // not excluded too
			names = append(names, n)
		}
	}
	more, hosts := s.lookUp(ctx, append(names, seen...))
	return append(slices.Clone(s.nets), more...), hosts
}

// Mentions: text names a target in scope: a URL, an address, a network or an allowlisted name.
func (s Scope) Mentions(text string) bool {
	for _, w := range strings.FieldsFunc(text, func(r rune) bool { return strings.ContainsRune(" \t\r\n,;'\"`<>()", r) }) {
		w = strings.ToLower(strings.TrimRight(w, ".:!?"))
		if strings.Contains(w, "://") {
			if s.CheckURL(w) == nil {
				return true
			}
			continue
		}
		if _, err := netip.ParsePrefix(w); err == nil {
			if s.checkTarget(w) == nil {
				return true
			}
			continue
		}
		h, _, _ := strings.Cut(w, "/")
		if a, err := netip.ParseAddrPort(h); err == nil {
			h = a.Addr().String()
		} else if strings.Count(h, ":") == 1 {
			h, _, _ = strings.Cut(h, ":")
		}
		if _, err := netip.ParseAddr(h); err == nil || s.hasName(strings.TrimSuffix(h, ".")) { // not inet_aton's short forms: "1.2" is a version
			if s.checkHost(h, true) == nil {
				return true
			}
		}
	}
	return false
}

// CheckURL allows a URL whose host is in scope. No scheme means http (as curl does).
func (s Scope) CheckURL(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return errors.New("empty URL")
	}
	if raw[0] == '-' { // curl would read "-Kfile@127.0.0.1" as a flag
		return fmt.Errorf("%q is a flag, not a URL", raw)
	}
	h, err := hostOf(raw)
	if err != nil {
		return err
	}
	if h == "" {
		if strings.Contains(raw, "$") { // the host itself is a shell variable: nothing to check
			return nil
		}
		return fmt.Errorf("URL %q has no host (truncated?)", raw)
	}
	return s.checkHost(h, true)
}

// hostOf pulls the host out of a URL without url.Parse: a variable glued onto the authority
// ("http://127.0.0.1:8101$p", the loop idiom) makes url.Parse reject the port, and the variable
// is a path suffix, not part of the host. "" when the host itself is a variable.
func hostOf(raw string) (string, error) {
	rest := raw
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
	}
	if rest == "" {
		return "", errors.New("empty URL")
	}
	auth := rest
	if i := strings.IndexAny(auth, "/?#"); i >= 0 {
		auth = auth[:i]
	}
	if i := strings.LastIndexByte(auth, '@'); i >= 0 { // userinfo ends at the last @
		auth = auth[i+1:]
	}
	if i := strings.IndexByte(auth, '$'); i >= 0 {
		auth = auth[:i]
	}
	if i := strings.IndexByte(auth, ']'); i >= 0 { // [::1]:8000 -> [::1]
		auth = auth[:i+1]
	} else if i := strings.IndexByte(auth, ':'); i >= 0 { // host:port -> host
		auth = auth[:i]
	}
	return auth, nil
}

// checkHost allows an in-scope IP (any form) or allowlisted name. numericIP: a bare integer counts as an IP
// (true in URLs; for tool arguments only values >= 2^24 do, so ports and counts are not taken for hosts).
func (s Scope) checkHost(h string, numericIP bool) error {
	h = strings.ToLower(strings.TrimSuffix(strings.Trim(h, "[]"), "."))
	if a, ok := parseIP(h); ok {
		if isDigits(h) && !numericIP && a.As4()[0] == 0 {
			return nil
		}
		if s.hasAddr(a) {
			return nil
		}
		return fmt.Errorf("%s is not an allowed target", h)
	}
	if s.hasName(h) {
		return nil
	}
	return fmt.Errorf("%s is not an allowed target", h)
}

// parseIP accepts IPv6, and IPv4 in any inet_aton form: 1-4 parts, each decimal, 0x-hex or 0-octal.
func parseIP(h string) (netip.Addr, bool) {
	if a, err := netip.ParseAddr(h); err == nil {
		return a.Unmap(), true
	}
	parts := strings.Split(h, ".")
	if len(parts) > 4 {
		return netip.Addr{}, false
	}
	var v uint64
	for i, p := range parts {
		base := 10
		if strings.HasPrefix(p, "0x") {
			p, base = p[2:], 16
		} else if len(p) > 1 && p[0] == '0' {
			p, base = p[1:], 8
		}
		if p == "" || strings.ContainsAny(p, "+-_") {
			return netip.Addr{}, false
		}
		n, err := strconv.ParseUint(p, base, 32)
		if err != nil {
			return netip.Addr{}, false
		}
		if i < len(parts)-1 { // leading parts are single bytes; the last fills the rest
			if n > 255 {
				return netip.Addr{}, false
			}
			v = v<<8 | n
		} else {
			rest := uint(8 * (4 - i))
			if rest < 32 && n >= 1<<rest {
				return netip.Addr{}, false
			}
			v = v<<rest | n
		}
	}
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}), true
}

func isDigits(s string) bool {
	return s != "" && strings.Trim(s, "0123456789") == ""
}

// netTools: programs whose positional arguments are hosts/URLs, with their flags that take a value
// (skipped when looking for hosts). Flags whose value IS a host (curl -x, ssh -J, nc -x) are left out on purpose.
var netTools = map[string]string{
	"curl": "-o -d -D -H -b -c -A -u -X -m -w -F -e -T -K -E -r -C -Y -y -z --dump-header --output --data --data-raw --data-binary " +
		"--data-urlencode --header --cookie --cookie-jar --user-agent --user --request --max-time --write-out " +
		"--form --referer --upload-file --config --connect-timeout --retry",
	"wget": "-O -o -a -U -P -t -T -i -e --header --user-agent --post-data --post-file --body-data --method " +
		"--output-document --tries --timeout --directory-prefix",
	"nc":         "-p -w -i -q -e -c -s -X -I -O -T",
	"ncat":       "-p -w -i -q -e -c -s -X -I -O -T",
	"netcat":     "-p -w -i -q -e -c -s -X -I -O -T",
	"nmap":       "-p -oN -oX -oG -oA -oS -iL -e -g --script --script-args --exclude --excludefile --max-rate --min-rate --top-ports --source-port",
	"ping":       "-c -i -W -w -s -t -I -l -p -Q",
	"ping6":      "-c -i -W -w -s -t -I -l -p -Q",
	"ssh":        "-p -i -l -o -L -R -D -F -E -c -m -b -e -O -Q -S -W -w",
	"telnet":     "",
	"ftp":        "",
	"dig":        "-p -t -c -q -k -f",
	"host":       "-t -c -W -R -N",
	"nslookup":   "",
	"traceroute": "-m -p -q -w -f -i -s",
}

// wrappers run the command after them (shell keywords too); their own flags and numbers are skipped.
var wrappers = map[string]bool{"sudo": true, "timeout": true, "env": true, "nohup": true, "time": true,
	"nice": true, "stdbuf": true, "command": true, "exec": true, "xargs": true, "watch": true, "proxychains": true,
	"proxychains4": true, "torsocks": true, "if": true, "then": true, "else": true, "elif": true, "do": true,
	"while": true, "until": true, "!": true, "{": true, "}": true}

var recordRE = regexp.MustCompile(`(?i)^(a|aaaa|any|axfr|caa|cname|dnskey|ds|hinfo|https|in|mx|naptr|ns|nsec|ptr|soa|srv|svcb|tlsa|txt)$`)

var shells = map[string]bool{"bash": true, "sh": true, "zsh": true, "dash": true, "ash": true}

var (
	phpRE    = regexp.MustCompile(`(?i)\b(?:php|phar|zip|glob|expect|compress\.(?:zlib|bzip2)|data)://`) // PHP's wrappers: no host follows, and nothing here connects with them
	urlRE    = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s'"<>()|;&` + "`" + `]+`)
	substRE  = regexp.MustCompile(`\$\(([^()]*)\)|` + "`([^`]*)`")
	assignRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
)

// CheckCommand allows a shell command only if every host it would contact is in scope.
func (s Scope) CheckCommand(cmd string) error {
	if strings.TrimSpace(cmd) == "" {
		return errors.New("empty command")
	}
	for _, m := range urlRE.FindAllString(phpRE.ReplaceAllString(cmd, " "), -1) {
		h, err := hostOf(m)
		if err != nil {
			return err
		}
		if h != "" && h != "[^" { // "": the host is a shell variable, nothing to check here; [^: a search pattern such as https://[^"]+
			if err := s.checkHost(h, true); err != nil {
				return err
			}
		}
	}
	// what looks like a command substitution counts even in single quotes, where a target may run it. The shell's own
	// ones are read by split, so a piece that only looks like one may be no complete command.
	for rest := cmd; ; {
		m := substRE.FindStringSubmatchIndex(rest)
		if m == nil {
			break
		}
		at := 2 // $(...)
		if rest[m[0]] == '`' {
			at = 4
		}
		inner := rest[m[at]:m[at+1]] // may be empty: `` in a text the command writes
		if strings.TrimSpace(inner) != "" {
			var cut cutShort
			if err := s.CheckCommand(inner); err != nil && !errors.As(err, &cut) {
				return err
			}
		}
		rest = rest[:m[0]] + " _ " + rest[m[1]:]
	}
	words, err := split(cmd)
	if err != nil {
		return err
	}
	stage := []string{}
	for _, w := range append(words, sep) {
		if w != sep {
			stage = append(stage, w)
			continue
		}
		if err := s.checkStage(stage); err != nil {
			return err
		}
		stage = stage[:0]
	}
	return nil
}

func (s Scope) checkStage(st []string) error {
	i := 0
	for i < len(st) && (assignRE.MatchString(st[i]) || wrappers[st[i]]) {
		w := wrappers[st[i]]
		i++
		for w && i < len(st) && (strings.HasPrefix(st[i], "-") || isDigits(strings.TrimRight(st[i], ".smhd"))) {
			i++
		}
	}
	if i >= len(st) {
		return nil
	}
	prog, args := path.Base(st[i]), st[i+1:]
	if prog == "eval" {
		return s.CheckCommand(strings.Join(args, " "))
	}
	if shells[prog] {
		for j, a := range args {
			if j+1 < len(args) && strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.HasSuffix(a, "c") {
				return s.CheckCommand(args[j+1])
			}
		}
		return nil
	}
	vf, ok := netTools[prog]
	if !ok {
		return nil
	}
	valueFlags := " " + vf + " "
	for j := 0; j < len(args); j++ {
		a := args[j]
		if a == "--" {
			for _, t := range args[j+1:] {
				if err := s.checkTarget(t); err != nil {
					return err
				}
			}
			return nil
		}
		if strings.HasPrefix(a, "-") {
			if takesValue(a, valueFlags) {
				j++
			}
			continue
		}
		if (prog == "dig" || prog == "host" || prog == "nslookup") && recordRE.MatchString(a) { // dig A acme.com
			continue
		}
		if err := s.checkTarget(a); err != nil {
			return err
		}
	}
	return nil
}

// takesValue: the flag consumes the next argument. -sX: X is last, so yes; -XPOST: the value is glued on.
func takesValue(f, valueFlags string) bool {
	if strings.Contains(f, "=") {
		return false
	}
	if strings.Contains(valueFlags, " "+f+" ") {
		return true
	}
	if strings.HasPrefix(f, "--") || len(f) < 2 {
		return false
	}
	for k := 1; k < len(f); k++ {
		if strings.Contains(valueFlags, " -"+string(f[k])+" ") {
			return k == len(f)-1
		}
	}
	return false
}

// checkTarget checks one positional argument of a network tool: URL, [user@]host[:port][/path], or CIDR.
func (s Scope) checkTarget(t string) error {
	if strings.Contains(t, "://") {
		return s.CheckURL(t)
	}
	if i := strings.LastIndex(t, "@"); i >= 0 {
		t = t[i+1:]
	}
	if p, err := netip.ParsePrefix(t); err == nil {
		for _, n := range s.nets {
			if n.Contains(p.Addr().Unmap()) && p.Bits()-(p.Addr().BitLen()-p.Addr().Unmap().BitLen()) >= n.Bits() {
				return nil
			}
		}
		return fmt.Errorf("%s is not inside the allowed targets", t)
	}
	if t == "" || strings.ContainsAny(t[:1], "/.~$") {
		return nil // a path or a variable, not a host
	}
	h, _, _ := strings.Cut(t, "/")
	if strings.HasPrefix(h, "[") {
		h, _, _ = strings.Cut(h[1:], "]")
	} else if strings.Count(h, ":") == 1 {
		h, _, _ = strings.Cut(h, ":")
	}
	if _, ok := parseIP(strings.ToLower(h)); ok {
		return s.checkHost(h, false)
	}
	l := strings.ToLower(strings.TrimSuffix(h, "."))
	if nameRE.MatchString(l) && strings.ContainsAny(l, "abcdefghijklmnopqrstuvwxyz") {
		return s.checkHost(h, false)
	}
	return nil
}

const sep = "\x00"

// cutShort: a command that isn't complete, as from a truncated argument.
type cutShort string

func (e cutShort) Error() string { return string(e) + " (truncated command?)" }

// split tokenizes like a shell: quotes and backslashes honoured, operators | ; & ( ) < > and newline become sep.
// The commands inside $(...) and `...` come last. An unclosed quote is an error (a truncated argument).
func split(cmd string) ([]string, error) {
	words, _, err := tokens(cmd, false)
	return words, err
}

// subst reads the $(...) or `...` that text starts with: its words and its length, 0 if there is none.
func subst(text string, quoted bool) ([]string, int, error) {
	if strings.HasPrefix(text, "$(") {
		words, n, err := tokens(text[2:], true)
		return words, n + 3, err
	}
	for j := 1; text[0] == '`' && j < len(text); j++ {
		if text[j] == '\\' {
			j++
		} else if text[j] == '`' {
			in := strings.NewReplacer("\\`", "`", `\\`, `\`, `\$`, `$`).Replace(text[1:j])
			if quoted {
				in = strings.ReplaceAll(in, `\"`, `"`)
			}
			words, _, err := tokens(in, false)
			return words, j + 1, err
		}
	}
	return nil, 0, nil
}

// heredoc: the line that ends it, whether <<- strips tabs, and whether $(...) runs in it (not after <<'EOF').
type heredoc struct {
	end        string
	tabs, runs bool
}

// tokens does split's work. nested: cmd starts inside a $(, and the index of its ) comes back too.
func tokens(cmd string, nested bool) ([]string, int, error) {
	var out, subs []string
	var cur strings.Builder
	var heredocs []heredoc // their bodies start at the next newline
	depth := 0
	sub := func(i, end int, quoted bool) (int, error) {
		words, n, err := subst(cmd[i:end], quoted)
		if n > 0 {
			subs = append(append(subs, sep), words...)
		}
		return n, err
	}
	inWord := false
	flush := func() {
		if inWord {
			out = append(out, cur.String())
			cur.Reset()
			inWord = false
		}
	}
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		switch {
		case c == '\'':
			j := strings.IndexByte(cmd[i+1:], '\'')
			if j < 0 {
				return nil, 0, cutShort("unclosed ' quote")
			}
			cur.WriteString(cmd[i+1 : i+1+j])
			inWord, i = true, i+1+j
		case strings.HasPrefix(cmd[i:], "$'"): // here \' closes nothing
			for i += 2; i < len(cmd) && cmd[i] != '\''; i++ {
				if cmd[i] == '\\' && i+1 < len(cmd) {
					cur.WriteByte(cmd[i])
					i++
				}
				cur.WriteByte(cmd[i])
			}
			if i >= len(cmd) {
				return nil, 0, cutShort("unclosed ' quote")
			}
			inWord = true
		case c == '"':
			i++
			for ; i < len(cmd) && cmd[i] != '"'; i++ {
				if n, err := sub(i, len(cmd), true); err != nil {
					return nil, 0, err
				} else if n > 0 {
					cur.WriteByte(cmd[i])
					i += n - 1
					continue
				}
				if cmd[i] == '\\' && i+1 < len(cmd) && strings.IndexByte("$`\"\\\n", cmd[i+1]) >= 0 {
					i++
				}
				cur.WriteByte(cmd[i])
			}
			if i >= len(cmd) {
				return nil, 0, cutShort("unclosed \" quote")
			}
			inWord = true
		case c == '\\' && i+1 < len(cmd):
			i++
			cur.WriteByte(cmd[i])
			inWord = true
		case c == '`' || strings.HasPrefix(cmd[i:], "$("):
			n, err := sub(i, len(cmd), false)
			if err != nil {
				return nil, 0, err
			}
			cur.WriteByte(c) // stands for what comes out, which nobody knows yet
			inWord, i = true, i+max(n, 1)-1
		case c == '#' && !inWord: // a comment
			for i+1 < len(cmd) && cmd[i+1] != '\n' {
				i++
			}
		case c == ' ' || c == '\t':
			flush()
		case strings.HasPrefix(cmd[i:], "<<<"): // here-string: a plain word follows
			flush()
			out, i = append(out, sep), i+2
		case strings.HasPrefix(cmd[i:], "<<"):
			flush()
			out = append(out, sep)
			j, tabs := i+2, strings.HasPrefix(cmd[i:], "<<-")
			if tabs {
				j++
			}
			for j < len(cmd) && (cmd[j] == ' ' || cmd[j] == '\t') {
				j++
			}
			k := j
			for k < len(cmd) && strings.IndexByte(" \t\n;|&<>()", cmd[k]) < 0 {
				k++
			}
			d := strings.Trim(cmd[j:k], `'"\`)
			if d == "" {
				return nil, 0, cutShort("<< without a delimiter")
			}
			heredocs = append(heredocs, heredoc{d, tabs, d == cmd[j:k]})
			i = k - 1
		case c == '\n' && len(heredocs) > 0:
			// skip each body (only its $(...) is shell syntax) up to its delimiter line; unterminated runs to the end, as in bash
			flush()
			out = append(out, sep)
			p := i + 1
			for _, d := range heredocs {
				from, to := p, len(cmd)
				for p < len(cmd) {
					e := strings.IndexByte(cmd[p:], '\n')
					if e < 0 {
						e = len(cmd) - p
					}
					line, at := cmd[p:p+e], p
					p += e + 1
					if d.tabs {
						line = strings.TrimLeft(line, "\t")
					}
					if line == d.end {
						to = at
						break
					}
				}
				for q := from; d.runs && q < to; q++ {
					if cmd[q] == '\\' {
						q++
					} else if n, err := sub(q, to, false); err != nil {
						return nil, 0, err
					} else if n > 0 {
						q += n - 1
					}
				}
			}
			heredocs, i = nil, p-1
		case strings.IndexByte("|;&()<>\n", c) >= 0:
			flush()
			if c == '(' {
				depth++
			} else if c == ')' {
				if depth--; nested && depth < 0 {
					return append(out, subs...), i, nil
				}
			}
			out = append(out, sep)
		default:
			cur.WriteByte(c)
			inWord = true
		}
	}
	if nested {
		return nil, 0, cutShort("unclosed $(")
	}
	flush()
	return append(out, subs...), 0, nil
}
