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
	"aws": "cloud-misconfiguration", "azure": "cloud-misconfiguration", "gcp": "cloud-misconfiguration", "s3": "cloud-misconfiguration", "iam": "cloud-misconfiguration", "cognito": "cloud-misconfiguration", "firebase": "backend-service", "supabase": "backend-service", "pocketbase": "backend-service", "appwrite": "backend-service",
	"kerberoasting": "active-directory", "kerberos": "active-directory", "bloodhound": "active-directory", "adcs": "ad-certificates", "certipy": "ad-certificates",
	"entra": "entra-id", "m365": "entra-id", "pivot": "lateral-movement", "suid": "linux-privesc", "seimpersonate": "windows-privesc", "smb": "network-services", "snmp": "network-services", "nfs": "network-services",
	"redis": "open-databases", "elasticsearch": "open-databases", "mongodb": "open-databases", "memcached": "open-databases", "wpa2": "wifi", "wlan": "wifi", "plc": "industrial", "scada": "industrial", "modbus": "industrial",
	"woocommerce": "wordpress", "laravel": "php-frameworks", "symfony": "php-frameworks", "livewire": "php-frameworks", "django": "python-web", "flask": "python-web", "fastapi": "python-web", "nestjs": "node-web", "rails": "rails-web", "express": "node-web",
	"sharepoint": "dotnet-web", "viewstate": "dotnet-web", "confluence": "enterprise-apps", "jira": "enterprise-apps", "weblogic": "enterprise-apps", "tomcat": "enterprise-apps", "salesforce": "saas-platforms", "servicenow": "saas-platforms",
	"terraform": "infrastructure-code", "tfstate": "infrastructure-code", "helm": "infrastructure-code", "electron": "desktop-apps", "tauri": "desktop-apps", "xpc": "macos", "scim": "sso-provisioning", "wsdl": "soap",
	"cypher": "graph-databases", "neo4j": "graph-databases", "csp": "csp-bypass", "webhook": "webhooks", "qdrant": "rag", "hashcat": "password-cracking", "epss": "fix-priority", "kev": "fix-priority", "stride": "threat-model",
	"retest": "fix-check", "sigma": "detection-rules", "yara": "detection-rules", "suricata": "detection-rules", "evtx": "windows-logs", "sysmon": "windows-logs", "cloudtrail": "cloud-logs", "phishing": "phishing-mail",
	"citrix": "vpn-appliances", "netscaler": "vpn-appliances", "fortigate": "vpn-appliances", "fortinet": "vpn-appliances", "fortios": "vpn-appliances", "globalprotect": "vpn-appliances", "ivanti": "vpn-appliances", "mssql": "sql-server", "sqlserver": "sql-server", "oktapreview": "okta", "jsonp": "xssi", "encryption": "crypto-review", "ivs": "crypto-review", "mecm": "sccm", "configmgr": "sccm", "veeam": "backup-servers", "nakivo": "backup-servers", "vbk": "backup-servers", "joomla": "cms", "drupal": "cms", "magento": "cms", "grafana": "monitoring-platforms", "prometheus": "monitoring-platforms", "zabbix": "monitoring-platforms", "splunk": "monitoring-platforms", "kibana": "monitoring-platforms", "wazuh": "monitoring-platforms", "passkey": "passkeys", "webauthn": "passkeys", "fido2": "passkeys", "hashicorp": "vault", "openbao": "vault", "argocd": "gitops", "fluxcd": "gitops", "tekton": "gitops", "openshift": "openshift-rancher", "rancher": "openshift-rancher", "pfsense": "network-devices", "mikrotik": "network-devices", "junos": "network-devices", "pickle": "model-files", "safetensors": "model-files", "printer": "office-devices", "printers": "office-devices", "hikvision": "office-devices", "onvif": "office-devices", "rtsp": "office-devices", "prefetch": "windows-artifacts", "amcache": "windows-artifacts", "shellbags": "windows-artifacts", "intune": "device-management", "jamf": "device-management", "mdm": "device-management", "sbom": "dependency-audit", "osv": "dependency-audit", "spf": "mail-spoofing", "dmarc": "mail-spoofing", "dkim": "mail-spoofing", "spoofing": "mail-spoofing", "sonicwall": "vpn-appliances", "vcenter": "vmware", "esxi": "vmware", "vsphere": "vmware", "sip": "voip", "asterisk": "voip", "freepbx": "voip", "pbx": "voip", "ble": "bluetooth", "gatt": "bluetooth", "btsnoop": "bluetooth", "ioc": "threat-intel", "iocs": "threat-intel", "stix": "threat-intel", "misp": "threat-intel", "pci": "compliance-mapping", "soc2": "compliance-mapping", "iso27001": "compliance-mapping", "hipaa": "compliance-mapping", "nist": "compliance-mapping", "netweaver": "sap", "fiori": "sap",
	"forgot": "password-reset", "reset": "password-reset"}

// builds: words of alias that people also write programs with: a task with one of them and nothing about security gets no playbook.
var builds = map[string]bool{"redis": true, "elasticsearch": true, "mongodb": true, "laravel": true, "symfony": true, "livewire": true, "django": true, "flask": true, "fastapi": true, "rails": true, "nestjs": true, "express": true,
	"jira": true, "confluence": true, "salesforce": true, "terraform": true, "helm": true, "electron": true, "tauri": true, "supabase": true, "firebase": true, "webhook": true, "csp": true, "qdrant": true, "neo4j": true,
	"cypher": true, "woocommerce": true, "smb": true, "nfs": true, "tomcat": true, "pivot": true,
	"vcenter": true, "esxi": true, "vsphere": true, "sip": true, "asterisk": true, "ble": true, "gatt": true, "fiori": true, "stix": true}

var securityRE = regexp.MustCompile(`(?i)\b(tests?|pen-?test\w*|check|secur\w*|vuln\w*|hunt|hack\w*|attack\w*|exploit\w*|audit|review|scan\w*|scope|bugs?|inject\w*|forged?|leak\w*|bypass\w*|open|strangers?|guests?|finding|domain|shell|in this|ctf|flag|challenge|report)\b`)

// fitting: up to 3 playbooks for a text, best first. sure: the text names the bug (or the server) itself.
func (x *Extra) fitting(text string) (out []Skill, sure bool) {
	text = nextJS.ReplaceAllString(text, "nextjs")
	text = domains.ReplaceAllString(text, " ") // sql.example.com is no SQL injection
	has := map[string]bool{}
	for _, w := range docWord.FindAllString(strings.ToLower(text), -1) {
		if builds[w] && !securityRE.MatchString(text) {
			return nil, false
		}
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
		if x.aside(s.Name) && !e.named {
			continue
		}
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
	{regexp.MustCompile(`rO0AB[A-Za-z0-9+/]|\bO:\d+:"[\w\\]+":\d+:\{`), "insecure-deserialization", "a serialized object", false},
	{regexp.MustCompile(`name="?SAML(Request|Response)|[?&]SAMLRequest=`), "saml-injection", "a SAML login", false},
	{regexp.MustCompile(`(?i)"__typename"|must have a selection of subfields|must provide (a )?query string|["'/]graphql\b`), "graphql", "a GraphQL endpoint", false},
	{regexp.MustCompile(`\.nocache\.js`), "google-web-toolkit", "a GWT app", false},
	{regexp.MustCompile(`"/?actuator/|/actuator/(health|env)|Whitelabel Error Page`), "spring-boot", "a Spring Boot app", false},
	{regexp.MustCompile(`There isn't a GitHub Pages site here|<Code>NoSuchBucket</Code>|Fastly error: unknown domain|(?i)<title>No such app</title>`), "subdomain-takeover", "a provider's page for a name nobody holds", false},
	{regexp.MustCompile(`(?im)^x-jenkins: `), "ci-cd", "a Jenkins server", false},
	{regexp.MustCompile(`(?im)^mcp-session-id: |io\.modelcontextprotocol/|must accept both application/json and text/event-stream`), "mcp-servers", "an MCP server", false},
	{regexp.MustCompile(`system:(anonymous|serviceaccount:)|"kind": ?"PodList"`), "kubernetes", "a Kubernetes API", false},
	{regexp.MustCompile(`"AccessKeyId" ?: ?"A[KS]IA|\b[a-z]{2}-[a-z]+-\d:[0-9a-f]{8}-[0-9a-f]{4}-`), "cloud-misconfiguration", "a cloud account's key or Cognito pool", false},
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
	{regexp.MustCompile(`\.supabase\.co\b|sb_publishable_|\.firebaseio\.com|\.firebasedatabase\.app|firebaseConfig\b`), "backend-service", "a hosted database that the page talks to", false},
	{regexp.MustCompile(`/wp-content/|/wp-json/`), "wordpress", "a WordPress site", false},
	{regexp.MustCompile(`name="__VIEWSTATE"|(?im)^(x-aspnet-version|microsoftsharepointteamservices): |/_layouts/15/`), "dotnet-web", "an ASP.NET or SharePoint site", false},
	{regexp.MustCompile(`(?i)laravel_session|livewire/livewire|sf-toolbar|/_profiler/`), "php-frameworks", "a Laravel or Symfony app", false},
	{regexp.MustCompile(`name="authenticity_token"|/rails/active_storage/|Action Controller: Exception caught`), "rails-web", "a Ruby on Rails app", false},
	{regexp.MustCompile(`csrfmiddlewaretoken|Werkzeug/|Werkzeug Debugger|"loc": ?\["(query|body|path)"`), "python-web", "a Django, Flask or FastAPI app", false},
	{regexp.MustCompile(`(?im)^x-confluence-request-time: |ajs-version-number|^x-arequestid: `), "enterprise-apps", "a Jira or Confluence server", false},
	{regexp.MustCompile(`(?im)^set-cookie: (NSC_\w+|SVPNCOOKIE|DSSignInURL|webvpn\w*|MRHSession)=|/global-protect/login\.esp|/\+CSCOE\+/`), "vpn-appliances", "a VPN gateway", false},
	{regexp.MustCompile(`<apiType>(VirtualCenter|HostAgent)|/ui/vropspluginui|ID_VC_Welcome`), "vmware", "vCenter or ESXi", false},
	{regexp.MustCompile(`(?im)^server: SAP NetWeaver|^set-cookie: sap-usercontext=|/irj/portal`), "sap", "a SAP system", false},
	{regexp.MustCompile(`(?im)^(grpc-status: |content-type: application/grpc)`), "grpc", "a gRPC service", false},
	{regexp.MustCompile(`<wsdl:definitions|<soap(env)?:Envelope`), "soap", "a SOAP service", false},
	{regexp.MustCompile(`Neo\.ClientError\.`), "graph-databases", "a Neo4j error", true},
	{regexp.MustCompile(`[?&]X-(Amz|Goog)-Signature=`), "presigned-urls", "a signed storage link", false},
	{regexp.MustCompile(`addEventListener\(["']message["']`), "postmessage", "a page that listens to other windows", false},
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
