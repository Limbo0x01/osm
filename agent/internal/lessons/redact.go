// Package lessons turns a confirmed find into a playbook the agent loads next time: the record
// (every tool call, the gate's verdicts) becomes a short Markdown lesson, saved with the user's
// playbooks in ~/.osm/skills and marked learned. Redaction runs first, so no token, cookie or
// hostname ever leaves the box: lessons travel between programs, they are not one target's notes.
package lessons

import (
	"regexp"
	"strings"
)

var (
	// longest first, so a URL eats its own cookies/keys before the generic rules see them
	jwtRE    = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b`)
	keyRE    = regexp.MustCompile(`\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|AKIA[0-9A-Z]{16})\b`)
	urlRE    = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s'"<>()|;&` + "`" + `]+`)
	cookieRE = regexp.MustCompile(`(?im)^((?:Cookie|Set-Cookie):\s*)([^\r\n]+)`)
	bearerRE = regexp.MustCompile(`(?i)(Authorization:\s*Bearer\s+)\S+`)
	basicRE  = regexp.MustCompile(`(?i)(Authorization:\s*Basic\s+)\S+`)
	userRE   = regexp.MustCompile(`(?m)(^|\s)(-u|--user)\s*([A-Za-z0-9_.-]+:[^\s"']+)`)
	kvRE     = regexp.MustCompile(`(?i)\b(token|password|passwd|secret|api[_-]?key|apikey|auth|session|sid|jwt|cookie)=([^\s&"';]+)`)
	// a secret after a colon: JSON fields, headers, YAML, "password: x"
	fieldRE = regexp.MustCompile(`(?i)(["']?\b[\w-]*(?:token|passw(?:or)?d|pwd|secret|api[_-]?key|jwt|session|credential)[\w-]*["']?[ \t]*:[ \t]*)("(?:[^"\\]|\\.)*"|'[^']*'|[^\s,;}'"]+)`)
	pairRE  = regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_]*)=([^\s&"';]{8,})`) // any name=value with a real value: -b pairs, query params
	uuidRE  = regexp.MustCompile(`\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b`)
	ipRE    = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	hexRE   = regexp.MustCompile(`\b[0-9a-fA-F]{16,}\b`)
	flagRE  = regexp.MustCompile(`\b([A-Za-z0-9_]{1,20})\{[^\s{}]{3,100}\}`)
	// a bare hostname after a scheme-less path: "app.example.com:8443/api" -> "HOST:8443/api"
	hostRE = regexp.MustCompile(`\b(?:[a-z0-9-]+\.)+[a-z]{2,}(:\d+)?`)
)

// Secrets masks only what gives access: tokens, cookies, passwords, keys. Hosts and addresses stay, so the text still
// says where. For what stays about one target, such as a recon map given to a colleague.
func Secrets(s string) string { return values(shapes(s)) }

func shapes(s string) string {
	s = jwtRE.ReplaceAllString(s, "JWT")
	return keyRE.ReplaceAllString(s, "[masked]")
}

func values(s string) string {
	s = cookieRE.ReplaceAllString(s, "${1}name=VALUE; other=VALUE")
	s = bearerRE.ReplaceAllString(s, "${1}TOKEN")
	s = basicRE.ReplaceAllString(s, "${1}CREDENTIALS")
	s = userRE.ReplaceAllString(s, "${1}${2} CREDENTIALS")
	s = fieldRE.ReplaceAllString(s, "${1}VALUE")
	return kvRE.ReplaceAllString(s, "${1}=VALUE")
}

// Redact generalizes one record string for a lesson: hosts, ports stay, values go. Deterministic,
// so the model never sees a secret either (the prompt is already redacted).
func Redact(s string) string {
	s = shapes(s)
	s = urlRE.ReplaceAllStringFunc(s, func(u string) string {
		// scheme://user@host:port/path?query -> scheme://HOST:port/path?query
		rest := u[strings.Index(u, "://")+3:]
		end := strings.IndexAny(rest, "/?#")
		auth, tail := rest, ""
		if end >= 0 {
			auth, tail = rest[:end], rest[end:]
		}
		if i := strings.LastIndexByte(auth, '@'); i >= 0 {
			auth = auth[i+1:]
		}
		if i := strings.IndexByte(auth, ':'); i >= 0 { // keep the port, drop the host
			auth = "HOST" + auth[i:]
		} else {
			auth = "HOST"
		}
		return u[:strings.Index(u, "://")+3] + auth + tail
	})
	s = values(s)
	s = flagRE.ReplaceAllString(s, "${1}{...}")
	s = uuidRE.ReplaceAllString(s, "UUID") // before pairRE: a UUID is a UUID, not a value
	s = ipRE.ReplaceAllString(s, "IP")
	s = hexRE.ReplaceAllString(s, "HEX")
	s = pairRE.ReplaceAllString(s, "${1}=VALUE")
	s = bareHosts(s)
	return s
}

// bareHosts masks hostnames left outside URLs (app.example.com:8443/api). A match preceded by
// / ? & is a path or query segment, not a host, and a file name (cat robots.txt) or a call (requests.get() isn't
// one either: skip them.
func bareHosts(s string) string {
	locs := hostRE.FindAllStringIndex(s, -1)
	if len(locs) == 0 {
		return s
	}
	var b strings.Builder
	last := 0
	for _, l := range locs {
		if l[0] > 0 && strings.ContainsRune("/?&", rune(s[l[0]-1])) || isFile(s[l[0]:l[1]]) || l[1] < len(s) && s[l[1]] == '(' {
			continue
		}
		b.WriteString(s[last:l[0]])
		if i := strings.IndexByte(s[l[0]:l[1]], ':'); i >= 0 {
			b.WriteString("HOST" + s[l[0]+i:l[1]])
		} else {
			b.WriteString("HOST")
		}
		last = l[1]
	}
	return b.String() + s[last:]
}

var (
	fileExt = regexp.MustCompile(`\.(txt|html?|php\d?|m?js|css|json|xml|ya?ml|toml|ini|conf|cfg|env|log|csv|sql|db|sqlite|bak|old|tmp|out|bin|exe|dll|elf|pcap|png|jpe?g|gif|svg|ico|pdf|docx?|xlsx?|tar|gz|tgz|xz|bz2|rar|jar|war|class|asp|aspx|jsp|java|go|c|h|cpp|rb|key|pem|crt|wasm)$`)
	// extensions that are also top-level domains: a file unless there is a subdomain
	fileOrTLD = regexp.MustCompile(`^[^.]+\.(py|sh|pl|rs|md|so|zip)$`)
)

func isFile(s string) bool { return fileExt.MatchString(s) || fileOrTLD.MatchString(s) }
