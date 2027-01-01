package tools

import (
	"cmp"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Which playbooks fit: by the words of a task, and by what an answer shows. With a hundred of them a model never asks for the
// list, so osm names the one or two that fit, at the moment they do.

var (
	fitStop = regexp.MustCompile(`^(test\w*|attack\w*|target\w*|app|apps|application|user\w*|find\w*|file|web|site|pag|page|code|input|server|bug|secur\w*|vulnerab\w*|exploit\w*|techniqu\w*|provid\w*|challeng\w*|when|not|by|as|at|be|has|have|then|them|one|own|other|its|into|you|your|that|if|no|without|with|name|run|solv\w*|write|script|python|data|http|https|url|host|work\w*|includ\w*|all|any|get|set|list|check|new|flag|print|report|request|answer|look|open|read|chang\w*|number|line|tool\w*|agent|skill\w*|model|used|need\w*|real|time|first|after|before|each|only|try|give|start|end|public|privat\w*|account\w*)$`)
	domains = regexp.MustCompile(`(?i)https?://\S+|\b[\w-]+(\.[\w-]+)+\b`)
	nextJS  = regexp.MustCompile(`(?i)\bnext\.js\b`) // no domain
)

const maxHints = 5 // a conversation: more is noise

// alias: how people call a bug, where neither the playbook's name nor its description says it.
var alias = map[string]string{"sqli": "sql-injection", "sqlmap": "sql-injection", "nosqli": "nosql-injection", "bola": "idor", "traversal": "directory-traversal",
	"deserialization": "insecure-deserialization", "websocket": "web-sockets", "websockets": "web-sockets", "ratelimit": "brute-force-rate-limit",
	"subdomain": "recon-names", "subdomains": "recon-names", "crackme": "ctf-reverse", "decompile": "ctf-reverse", "disassemble": "ctf-reverse", "reverse": "ctf-reverse", "ctf": "solve-challenge",
	"csrf": "cross-site-request-forgery", "cspt": "client-side-path-traversal", "lfi": "file-inclusion", "rfi": "file-inclusion", "hpp": "parameter-pollution",
	"redos": "regular-expression", "cswsh": "web-sockets", "cors": "cors-misconfiguration", "crlf": "crlf-injection", "saml": "saml-injection", "ldap": "ldap-injection",
	"csti": "ssti", "chain": "exploit-chaining", "chaining": "exploit-chaining", "waf": "waf-bypass", "cve": "cve-exploits", "bopla": "mass-assignment", "vhost": "virtual-hosts", "vhosts": "virtual-hosts", "pcap": "ctf-forensics", "smuggling": "request-smuggling",
	"mfa": "mfa-bypass", "2fa": "mfa-bypass", "otp": "mfa-bypass", "totp": "mfa-bypass", "logout": "session-management", "fixation": "session-management",
	"spring": "spring-boot", "springboot": "spring-boot", "actuator": "spring-boot", "jenkins": "ci-cd", "cicd": "ci-cd",
	"ipa": "ios", "iphone": "ios", "solidity": "smart-contracts", "defi": "smart-contracts", "honeypot": "token-contracts", "pii": "personal-data",
	"bfla": "admin-functions", "k8s": "kubernetes", "kubectl": "kubernetes", "kubelet": "kubernetes", "kubeconfig": "kubernetes", "apk": "android",
	"aws": "cloud-misconfiguration", "azure": "cloud-misconfiguration", "gcp": "cloud-misconfiguration", "s3": "cloud-misconfiguration", "iam": "cloud-misconfiguration", "cognito": "cloud-misconfiguration", "firebase": "cloud-misconfiguration",
	"forgot": "password-reset", "reset": "password-reset"}

// fitting: up to 3 playbooks for a text, best first. sure: the text names the bug (or the server) itself.
func (x *Extra) fitting(text string) (out []Skill, sure bool) {
	text = nextJS.ReplaceAllString(text, "nextjs")
	text = domains.ReplaceAllString(text, " ") // sql.example.com is no SQL injection
	has := map[string]bool{}
	for _, w := range docWord.FindAllString(strings.ToLower(text), -1) {
		has[alias[w]] = true
	}
	for _, w := range docWords(text) {
		has[w] = true
	}
	type entry struct {
		Skill
		words map[string]bool
		score float64
		named bool
	}
	var all []entry
	in := map[string]float64{}
	for _, s := range Skills(x.Skills) {
		if _, ok := x.MCP[s.Name]; s.Name == "rea" && !ok {
			continue // it says how to use a server that isn't here
		}
		e := entry{Skill: s, words: map[string]bool{}}
		for _, w := range docWords(s.Desc + " " + strings.ReplaceAll(s.Name, "-", " ")) {
			if !fitStop.MatchString(w) && !e.words[w] {
				e.words[w] = true
				in[w]++
			}
		}
		parts := docWords(strings.ReplaceAll(s.Name, "-", " "))
		e.named = has[s.Name] || len(parts) > 0 && !slices.ContainsFunc(parts, func(w string) bool { return !has[w] })
		if s.Name == "rea" && has["ctf-reverse"] { // the server that decompiles is here: before the general playbook
			e.named = true
		}
		all = append(all, e)
	}
	for i := range all {
		n := 0
		for w := range all[i].words {
			if has[w] {
				n++
				all[i].score += math.Log(float64(len(all)) / in[w])
			}
		}
		if n < 2 {
			all[i].score = 0
		}
		if all[i].named {
			all[i].score += 100
			if all[i].Name == "rea" {
				all[i].score += 100
			}
		}
	}
	slices.SortStableFunc(all, func(a, b entry) int { return cmp.Compare(b.score, a.score) })
	for _, e := range all[:min(3, len(all))] {
		if e.named || !all[0].named && e.score > 7.5 {
			out = append(out, e.Skill)
		}
	}
	return out, len(all) > 0 && all[0].named
}

// OfferPlaybooks names the playbooks and MCP servers a task fits; the one the task itself is about comes whole.
func (t *Tools) OfferPlaybooks(task string) string {
	if t.Extra == nil || t.Extra.Review { // a review has its own method
		return ""
	}
	var out []string
	fit, sure := t.Extra.fitting(task)
	fit = slices.DeleteFunc(fit, func(s Skill) bool { return t.had[s.Name] })
	if len(fit) > 0 && sure {
		if text, ok := t.playbook(fit[0].Name); ok {
			out = append(out, "osm added what fits this from its playbooks. Work by it, and say which steps you left out:\n"+text)
			fit = fit[1:]
		}
	}
	if len(fit) > 0 {
		var l []string
		for _, s := range fit {
			l = append(l, "- "+s.Name+": "+short(s.Desc))
		}
		out = append(out, "Playbooks that may fit too; load the one that does before you try that kind of bug:\n"+strings.Join(l, "\n"))
	}
	if len(t.Extra.MCP) > 0 && !t.servers && len(strings.Fields(task)) > 3 { // no greeting
		t.servers = true
		var l []string
		for _, n := range sortedNames(t.Extra.MCP) {
			l = append(l, strings.TrimSuffix("- "+n+": "+t.Extra.about(n), ": "))
		}
		out = append(out, "The user connected these MCP servers for you. If one is for this, load \"mcp\" before you try anything else; if not, leave them:\n"+strings.Join(l, "\n"))
	}
	return strings.Join(out, "\n\n")
}

// about: what an MCP server is for, in a line: as config.json or the server itself says, or its playbook.
func (x *Extra) about(name string) string {
	if a := x.MCP[name].About; a != "" {
		return a
	}
	for _, s := range Skills(x.Skills) {
		if s.Name == name {
			a, _, _ := strings.Cut(s.Desc, ". ")
			return cut(a, 160)
		}
	}
	return ""
}

type sign struct {
	re             *regexp.Regexp
	playbook, what string
	proof          bool // prove_injection is for it
}

// signs: what in an answer gives a kind of bug away, the clearest first.
var signs = []sign{
	{regexp.MustCompile(`(?i)you have an error in your sql syntax|unterminated quoted string|unclosed quotation mark|sqlite3?\.\w*error|sqlite_error|sqlstate\[|pg::syntaxerror|psycopg2\.errors|\bORA-\d{5}\b|syntax error at or near`), "sql-injection", "a database error", true},
	{regexp.MustCompile(`MongoServerError|MongoError|Cast to ObjectId failed|unknown operator: \$`), "nosql-injection", "a MongoDB error", false},
	{regexp.MustCompile(`jinja2\.exceptions|TemplateSyntaxError|freemarker\.(core|template)|Twig\\Error|org\.thymeleaf`), "ssti", "a template engine's error", true},
	{regexp.MustCompile(`(?i)failed to open stream|failed opening (required )?'|include\(\): `), "file-inclusion", "a PHP include error", true},
	{regexp.MustCompile(`(?m)^ref: refs/heads/`), "insecure-source-code-management", "a readable .git folder", false},
	{regexp.MustCompile(`rO0AB[A-Za-z0-9+/]|name="__VIEWSTATE"|\bO:\d+:"[\w\\]+":\d+:\{`), "insecure-deserialization", "a serialized object", false},
	{regexp.MustCompile(`name="?SAML(Request|Response)|[?&]SAMLRequest=`), "saml-injection", "a SAML login", false},
	{regexp.MustCompile(`(?i)"__typename"|must have a selection of subfields|must provide (a )?query string|["'/]graphql\b`), "graphql", "a GraphQL endpoint", false},
	{regexp.MustCompile(`\.nocache\.js`), "google-web-toolkit", "a GWT app", false},
	{regexp.MustCompile(`"/?actuator/|/actuator/(health|env)|Whitelabel Error Page`), "spring-boot", "a Spring Boot app", false},
	{regexp.MustCompile(`There isn't a GitHub Pages site here|<Code>NoSuchBucket</Code>|Fastly error: unknown domain|(?i)<title>No such app</title>`), "subdomain-takeover", "a provider's page for a name nobody holds", false},
	{regexp.MustCompile(`(?im)^x-jenkins: `), "ci-cd", "a Jenkins server", false},
	{regexp.MustCompile(`(?im)^mcp-session-id: |io\.modelcontextprotocol/|must accept both application/json and text/event-stream`), "mcp-servers", "an MCP server", false},
	{regexp.MustCompile(`system:(anonymous|serviceaccount:)|"kind": ?"PodList"`), "kubernetes", "a Kubernetes API", false},
	{regexp.MustCompile(`"AccessKeyId" ?: ?"A[KS]IA|\b[a-z]{2}-[a-z]+-\d:[0-9a-f]{8}-[0-9a-f]{4}-|\.firebaseio\.com|\.firebasedatabase\.app`), "cloud-misconfiguration", "a cloud account's key, Cognito pool or Firebase database", false},
	{regexp.MustCompile(`(?i)autocomplete=["']?one-time-code|name=["']?(otp|totp|mfa|2fa)(_?code)?\b`), "mfa-bypass", "a login's second step", false},
	{regexp.MustCompile(`(?i)[?&"](redirect_uri|response_type)=|openid-configuration`), "oauth", "an OAuth login", false},
	{regexp.MustCompile(`(?i)<input[^>]+type=["']?file\b`), "file-upload", "a file upload", false},
	{regexp.MustCompile(`(?i)new WebSocket\(|["']wss?://|/socket\.io/`), "web-sockets", "a WebSocket", false},
	{regexp.MustCompile(`(?i)cf-mitigated:|Attention Required! \| Cloudflare|request (was )?blocked by|Incapsula incident`), "waf-bypass", "a firewall's block page", false},
	{regexp.MustCompile(`(?i)[?&](file|filename|path|template|document|download)=[\w%./-]`), "directory-traversal", "a parameter that names a file", true},
	{regexp.MustCompile(`(?i)[?&](url|uri|webhook|feed|proxy|imageurl|callback_url)=[\w%:/]`), "ssrf", "a parameter that takes an address", false},
	{regexp.MustCompile(`(?i)access-control-allow-credentials: *true`), "cors-misconfiguration", "CORS with credentials", false},
	{regexp.MustCompile(`(?i)forgot[-_/ ]?password|reset[-_/ ]?(your )?password|password[-_/ ]?reset`), "password-reset", "a password reset flow", false},
	{regexp.MustCompile(`\beyJ[\w-]{10,}\.eyJ[\w-]{10,}\.`), "jwt", "a JWT", false},
	{regexp.MustCompile(`/_next/static/|id="__NEXT_DATA__"|self\.__next_f`), "nextjs", "a Next.js app", false},
}

// Sign: a line for the model under an answer of the target that shows what a playbook is about; "" when there is nothing
// new. Each playbook once, one per answer.
func (t *Tools) Sign(r Result) string {
	if t.Extra == nil || t.Extra.Review || !r.Ran || t.hints >= maxHints {
		return ""
	}
	for _, s := range signs {
		if t.had[s.playbook] || !s.re.MatchString(r.Out) {
			continue
		}
		if _, err := os.Stat(filepath.Join(t.Extra.Skills, s.playbook, "SKILL.md")); err != nil {
			continue
		}
		t.have(s.playbook)
		t.hints++
		how := "knowledge finds payloads"
		if s.proof {
			how = `prove_injection (load "proofs") settles it`
		}
		return fmt.Sprintf("\n(osm: this shows %s. load %q has the steps, %s)", s.what, s.playbook, how)
	}
	return ""
}

func (t *Tools) have(playbook string) {
	if t.had == nil {
		t.had = map[string]bool{}
	}
	t.had[playbook] = true
}
