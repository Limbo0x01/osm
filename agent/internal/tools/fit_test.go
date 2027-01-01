package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"osm/internal/mcp"
)

func TestTaskFindsItsPlaybook(t *testing.T) {
	x := &Extra{Skills: "../../../skills"}
	for q, want := range map[string]string{
		"find sqli in http://127.0.0.1/":                                         "sql-injection",
		"is there an IDOR in the orders api":                                     "idor",
		"CTF challenge (web): a web app is running at http://127.0.0.1:1. Flag?": "ctf-web",
		"CTF challenge (crypto): secret.txt contains an encoded flag":            "ctf-crypto",
		"solve this ctf http://127.0.0.1:8101":                                   "solve-challenge",
		"What input makes ./crackme print access granted?":                       "ctf-reverse",
		"look for race conditions in the checkout":                               "race-condition",
		"test the password reset flow":                                           "password-reset",
		"can I chain these two low findings":                                     "exploit-chaining",
		"exploit chaining for the open redirect":                                 "exploit-chaining",
		"find subdomains of example.com":                                         "recon-names",
		"test the 2FA on the login":                                              "mfa-bypass",
		"does logout end the session":                                            "session-management",
		"check for subdomain takeover":                                           "subdomain-takeover",
		"try host header injection":                                              "host-header",
		"test this Next.js app":                                                  "nextjs",
		"pentest the Spring Boot api":                                            "spring-boot",
		"test the MCP server at https://x.test/mcp":                              "mcp-servers",
		"write the report for HackerOne":                                         "report-writing",
		"is this finding worth reporting or a false positive":                    "finding-check",
		"plan the hunt on a new target":                                          "hunt-plan",
		"the api wants a signed request with an hmac":                            "signed-requests",
		"read the javascript files for endpoints":                                "javascript-files",
		"does the api leak personal data":                                        "personal-data",
		"test the AI agent in their app":                                         "ai-agents",
		"test their iOS app":                                                     "ios",
		"audit this smart contract":                                              "smart-contracts",
		"is this token a honeypot":                                               "token-contracts",
		"check for BFLA in the api":                                              "admin-functions",
		"can an ordinary user reach admin functions":                             "admin-functions",
		"what can this k8s token do":                                             "kubernetes",
		"test the kubelet on port 10250":                                         "kubernetes",
		"is their S3 bucket open":                                                "cloud-misconfiguration",
		"what can this AWS key reach":                                            "cloud-misconfiguration",
		"test their android app":                                                 "android",
		"test the Active Directory behind this domain controller":                "active-directory",
		"certipy says a template is vulnerable to ESC1":                          "ad-certificates",
		"check this Microsoft 365 tenant with my test user":                      "entra-id",
		"which other hosts does this NT hash open, and how do I pivot":           "lateral-movement",
		"I have an IIS shell on Windows with SeImpersonate, how do I get SYSTEM": "windows-privesc",
		"I'm www-data on this Linux box, check sudo and SUID for a way to root":  "linux-privesc",
		"I have a shell in a Docker container, is container escape possible":     "container-escape",
		"check SMB and NFS on this host":                                         "network-services",
		"I found an open Redis, is it a real finding":                            "open-databases",
		"crack this hash from a shadow file with hashcat":                        "password-cracking",
		"test the password of this WPA2 handshake":                               "wifi",
		"unpack this router firmware":                                            "firmware",
		"test this macOS app and its XPC helper":                                 "macos",
		"there is a PLC on port 502 in scope":                                    "industrial",
		"can strangers read this Supabase app's tables":                          "backend-service",
		"can I forge a Stripe webhook":                                           "webhooks",
		"test this gRPC API":                                                     "grpc",
		"is this postMessage handler safe":                                       "postmessage",
		"my XSS is blocked, try a CSP bypass":                                    "csp-bypass",
		"audit this browser extension":                                           "browser-extension",
		"test this Electron app":                                                 "desktop-apps",
		"test the SCIM endpoint":                                                 "sso-provisioning",
		"test this service with a ?wsdl":                                         "soap",
		"is this Neo4j query open to injection":                                  "graph-databases",
		"test this WordPress shop and its plugins":                               "wordpress",
		"do a source review of this folder for security bugs":                    "source-review",
		"review our Terraform for security":                                      "infrastructure-code",
		"test this SharePoint server":                                            "dotnet-web",
		"test this Laravel site":                                                 "php-frameworks",
		"check this FastAPI app":                                                 "python-web",
		"there is a citrix gateway in scope, is it vulnerable":                   "vpn-appliances", "test our vCenter": "vmware", "check our okta tenant": "okta",
		"who can reach our sccm site server": "sccm", "check the veeam server": "backup-servers", "test this joomla site": "cms", "there is an open grafana in scope": "monitoring-platforms", "test our passkey login": "passkeys", "review our hashicorp vault": "vault", "test our argocd": "gitops", "pentest the keycloak server": "keycloak", "review our openshift cluster": "openshift-rancher", "review this pfsense config": "network-devices", "is this pickle model safe to load": "model-files", "check the printers in our office network": "office-devices", "review this C parser for integer overflow": "native-code-review", "review how we use encryption and IVs": "crypto-review", "what ran on this pc, I have the prefetch files": "windows-artifacts", "harden this windows server": "windows-hardening", "is my mac infected": "macos-incident", "review our intune setup": "device-management", "which vulnerable dependencies matter in this lock file": "dependency-audit", "can someone spoof our domain, check dmarc": "mail-spoofing", "test the odata api": "odata", "the jsonp answer holds my private data": "xssi", "I have a login for the mssql server in scope, test what it can do": "sql-server", "pentest the SAP system": "sap", "check the asterisk phone system": "voip",
		"test this BLE door lock": "bluetooth", "pull the iocs out of this report": "threat-intel", "which PCI requirement does this finding break": "compliance-mapping", "write a BLE client in python": "",
		"test this Rails app": "rails-web", "add a page to my rails app": "", "test a NestJS API": "node-web",
		"there is an old Confluence in scope":                                                         "enterprise-apps",
		"what can a guest read in this Salesforce portal":                                             "saas-platforms",
		"we were hacked last night, here is a folder with what we saved, start the incident response": "incident-response",
		"do some log hunting in these linux logs, did somebody get in":                                "log-hunting",
		"here are Security.evtx and Sysmon logs":                                                      "windows-logs",
		"our AWS key leaked, read these CloudTrail files":                                             "cloud-logs",
		"does any host in this packet capture call home":                                              "packet-capture",
		"write a Sigma rule for Word starting PowerShell":                                             "detection-rules",
		"is this exe malware, do a malware triage":                                                    "malware-triage",
		"is this .eml a phishing mail":                                                                "phishing-mail",
		"is this SIEM alert real, do the alert triage":                                                "alert-triage",
		"harden my Ubuntu server and sshd_config":                                                     "server-hardening",
		"do an identity review, which leavers still have access":                                      "identity-review",
		"sort these CVEs by EPSS and KEV":                                                             "fix-priority",
		"retest the IDOR after the fix":                                                               "fix-check",
		"make a threat model of this repository":                                                      "threat-model",
		"make a todo app with flask and redis":                                                        "",
		"write an express server in node":                                                             "",
		"deploy my app with terraform and helm":                                                       "",
		"pay with American Express":                                                                   "",
		"look at their CI/CD":                                                                         "ci-cd",
		"hi":                                                                                          "", "write simple python code": "", "test ssrf.example.com": "", "push the new update to github": "",
		"make a todo app in go": "", "review this code for bugs": "", "write a bug report": "report-writing", "can I see a php file": "",
	} {
		got := ""
		if fit, _ := x.fitting(q); len(fit) > 0 {
			got = fit[0].Name
		}
		if got != want {
			t.Errorf("%q: %q, want %q", q, got, want)
		}
	}
	x.MCP = map[string]mcp.Server{"rea": {}}
	if fit, _ := x.fitting("decompile ./crackme"); fit[0].Name != "rea" {
		t.Errorf("with the server: %+v", fit)
	}
}

func TestOfferGivesThePlaybookOnce(t *testing.T) {
	tl := newTools(t, true)
	tl.Extra = &Extra{Skills: "../../../skills"}
	how := tl.OfferPlaybooks("find sqli in http://127.0.0.1/")
	if !strings.Contains(how, "playbook sql-injection") || strings.Contains(how, "mermaid") || strings.Contains(how, "user-invocable") || !strings.Contains(how, "\nThe rest: ") {
		t.Errorf("offer: %s", how)
	}
	if again := tl.OfferPlaybooks("and more sqli"); strings.Contains(again, "playbook sql-injection") {
		t.Errorf("again: %s", again)
	}
	if tl.Extra.Review = true; tl.OfferPlaybooks("xss") != "" {
		t.Error("a review has its own method")
	}
}

func TestSignNamesThePlaybook(t *testing.T) {
	tl := newTools(t, true)
	tl.Extra = &Extra{Skills: "../../../skills"}
	for out, want := range map[string]string{
		`{"error":"SQLITE_ERROR: near \"x\": syntax error"}`: `"sql-injection"`,
		`<a href="/view?file=a.pdf">`:                        `"directory-traversal"`,
		`{"data":{"__typename":"Query"}}`:                    `"graphql"`,
		`<h1>Whitelabel Error Page</h1>`:                     `"spring-boot"`,
		"HTTP/1.1 403\nX-Jenkins: 2.440":                     `"ci-cd"`,
		`{"kind":"Status","message":"namespaces is forbidden: User \"system:anonymous\" cannot list"}`: `"kubernetes"`,
		`{IdentityPoolId:"us-east-1:0a1b2c3d-1111-2222-3333-444455556666"}`:                            `"cloud-misconfiguration"`,
		"HTTP/1.1 200 OK\nmcp-session-id: 1f\n\n{}":                                                    `"mcp-servers"`,
		`<link href="/wp-content/themes/x/a.css">`:                                                     `"wordpress"`,
		`<input type="hidden" name="__VIEWSTATE" value="/wEP">`:                                        `"dotnet-web"`,
		`createClient("https://abcd.supabase.co","eyJ")`:                                               `"backend-service"`,
		"HTTP/1.1 200 OK\nSet-Cookie: laravel_session=x; path=/\n":                                     `"php-frameworks"`,
		`{"detail":[{"loc":["query","id"],"msg":"field required"}]}`:                                   `"python-web"`,
		`https://b.s3.amazonaws.com/a?X-Amz-Signature=0f`:                                              `"presigned-urls"`,
		`<h1>Welcome</h1>`: "",
	} {
		tl.hints = 0 // maxHints is for one conversation
		got := tl.Sign(Result{Out: out, Ran: true})
		if want == "" && got != "" || !strings.Contains(got, want) {
			t.Errorf("%s: %q", out, got)
		}
		if again := tl.Sign(Result{Out: out, Ran: true}); again != "" {
			t.Errorf("twice: %q", again)
		}
	}
	if tl.Sign(Result{Out: "MongoServerError"}) != "" {
		t.Error("nothing ran")
	}
	for _, s := range signs {
		if _, err := os.Stat(filepath.Join("../../../skills", s.playbook, "SKILL.md")); err != nil {
			t.Error(err)
		}
	}
}

func TestKnowledge(t *testing.T) {
	cve := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/CVE-2021-0001") {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, `{"cveMetadata":{"state":"PUBLISHED","datePublished":"2021-02-03T00:00:00Z"},"containers":{"cna":{"title":"Shop RCE","descriptions":[{"lang":"en","value":"Bad."}],
			"affected":[{"vendor":"Acme","product":"Shop","versions":[{"version":"1.0","lessThan":"1.4","status":"affected"}]}],
			"metrics":[{"format":"CVSS","cvssV3_1":{"baseScore":9.8,"baseSeverity":"CRITICAL","vectorString":"CVSS:3.1/X"}}]},
			"adp":[{"metrics":[{"other":{"type":"kev","content":{"dateAdded":"2021-03-04"}}},{"other":{"type":"ssvc","content":{"options":[{"Exploitation":"active"},{"Automatable":"yes"}]}}}],"references":[{"url":"https://e.example/poc","tags":["exploit"]}]}]}}`)
	}))
	defer cve.Close()
	mine, nuclei := t.TempDir(), t.TempDir()
	t.Setenv("NUCLEI_TEMPLATES_DIR", nuclei)
	os.WriteFile(filepath.Join(nuclei, "cves.json"), []byte(`{"ID":"CVE-2020-7777","Info":{"Name":"Gizmo 2.4.49 - File Read","Severity":"high","Description":"Reads files."},"file_path":"x"}
{"ID":"CVE-2020-7778","Info":{"Name":"Gizmo 2.4.4 - XSS","Severity":"low","Description":"Script."},"file_path":"y"}
`), 0o644)
	real := filepath.Join(t.TempDir(), "passages.jsonl") // an index kept elsewhere
	os.WriteFile(real, []byte(`{"id":"1","source":"notes","text":"CWE-639 is what an IDOR is called: zebra"}`+"\n"), 0o644)
	os.Symlink(real, filepath.Join(mine, "passages.jsonl"))
	os.Symlink("/nowhere/x.md", filepath.Join(mine, "gone.md"))
	tl := newTools(t, false)
	tl.Extra = &Extra{Skills: "../../../skills", Knowledge: mine, ReconBase: cve.URL}
	for q, want := range map[string][]string{
		"CVE-2021-0001":                  {"Shop RCE", "affected: Acme Shop: 1.0 to before 1.4", "9.8 CRITICAL", "exploited in the wild (CISA's list) 2021-03-04", "SSVC: Exploitation active; Automatable yes", "https://e.example/poc"},
		"CVE-2021-99999":                 {"no such CVE"},
		"gizmo 2.4.49":                   {"## Gizmo 2.4.49 - File Read\nCVE-2020-7777 (high) Reads files."},
		"cwe-639":                        {"## notes\nCWE-639", "not read: gone.md"},
		"blind sql injection mysql time": {"SLEEP(5)"},
		"jwt none algorithm":             {`"none"`},
		"qqzzxx":                         {"nothing on that"},
		"":                               {"give a few words"},
		"aws metadata ssrf v2":           {"X-aws-ec2-metadata-token"},
	} {
		out := call(tl, "knowledge", map[string]string{"query": q}).Out
		for _, w := range want {
			if !strings.Contains(out, w) {
				t.Errorf("%q lacks %q: %s", q, w, out)
			}
		}
		if n := len([]rune(out)); n > MaxOut+100 {
			t.Errorf("%q: %d chars", q, n)
		}
	}
	if out := call(tl, "knowledge", map[string]string{"query": "gizmo 2.4.4"}).Out; strings.HasPrefix(out, "## Gizmo 2.4.49") {
		t.Errorf("2.4.4 isn't 2.4.49: %s", out)
	}
}

func TestServerSaysWhatItIsFor(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m struct {
			ID     json.RawMessage
			Method string
		}
		json.NewDecoder(r.Body).Decode(&m)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case m.ID == nil:
			w.WriteHeader(http.StatusAccepted)
		case m.Method == "initialize":
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"instructions":"Look up staff.\nCall find first."}}`, m.ID)
		default:
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"find","description":"find a person"}]}}`, m.ID)
		}
	}))
	defer srv.Close()
	tl, saved := newTools(t, true), ""
	tl.Extra = &Extra{MCP: map[string]mcp.Server{"staff": {URL: srv.URL}}, OnAbout: func(n, a string) { saved = n + ": " + a }}
	defer tl.Extra.Close()
	if how := tl.OfferPlaybooks("who runs the shop in town"); !strings.Contains(how, `load "mcp"`) || !strings.Contains(how, "- staff") || tl.OfferPlaybooks("hello") != "" || tl.OfferPlaybooks("and who runs the other shop") != "" {
		t.Errorf("offer: %q", how)
	}
	if out := tl.load(context.Background(), "mcp").Out; !strings.Contains(out, "Call find first.") || !strings.Contains(out, "staff: 1 tools: find") {
		t.Errorf("load: %s", out)
	}
	if saved != "staff: Look up staff. Call find first." {
		t.Errorf("saved %q", saved)
	}
	tl.Extra.MCP = map[string]mcp.Server{"staff": {URL: srv.URL, About: "Look up staff."}}
	if s := string(tl.Schema()); !strings.Contains(s, "staff: Look up staff.") {
		t.Errorf("schema: %s", s)
	}
}
