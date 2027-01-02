package tools

import (
	"slices"
	"strings"
)

// What a workspace is for: its mission. Without a workspace it is "", and everything is offered.
const (
	Bounty = "bounty"
	CTF    = "ctf"
)

// Mission is a kind of work, and what osm has ready for it. A new playbook, MCP preset or command gets its place here.
type Mission struct {
	ID     string // as target.json, config.json and /mission have it
	Name   string // on its card
	Short  string // in a line of text
	About  string // in one line
	Covers string
	Ready  string   // the groups of tools that nearly every task of it needs: loaded from the first message on
	Books  string   // the playbooks that load's description names, when there are too many to list
	Keep   string   // CTF playbooks that it is offered all the same
	MCP    []string // the MCP servers that go with it, by their preset's name
	Kits   string   // its categories of /ctf-tools; "all" for every one that is for CTFs
	Less   string   // commands that lists leave out. Typed, they work
	Local  bool     // the work is on files that the user brings, not on a target
	Lacks  string   // what osm has nothing for. The user reads it on the card, and the agent is told
	How    string   `json:"-"` // the agent's method
}

var Missions = []Mission{
	{ID: Bounty, Name: "Bug Bounty", Short: "bug bounty", About: "Programs, scope, proven bugs, reports",
		Covers: "web applications, APIs, reconnaissance, IDOR, XSS, SSRF, SQL injection, business logic, reports",
		Ready:  "proofs", Books: "hunt-plan to choose what to test, idor, sql-injection, xss, ssrf, jwt, finding-check before a report",
		MCP: []string{"burp", "programs", "shodan"}, Less: "/ctf /ctf-tools",
		How: "the goal is bugs that the program accepts, proven by osm.\n" +
			"- Keep to the scope and the program's rules. Asked for a hunt without more: playbook hunt-plan, then one part of the target and one kind of bug at a time, each with its playbook.\n" +
			"- Prove with prove_injection, prove_xss or prove_callback; access bugs need two test accounts (/accounts). Then playbook finding-check, and the user gets /report.\n" +
			"- Show impact with the least data. Don't look for flags."},
	{ID: CTF, Name: "CTF", Short: "CTF", About: "Challenges of every category, and their flags",
		Covers: "web, pwn, reverse engineering, cryptography, forensics, OSINT, steganography, privilege escalation",
		Ready:  "jobs", Books: "solve-challenge when the category is unclear, ctf-web, ctf-pwn, ctf-reverse, ctf-crypto, ctf-forensics, ctf-misc, sql-injection",
		MCP: []string{"rea", "burp", "virustotal"}, Kits: "all", Less: "/fast-hunt /recon /rules /accounts /report",
		How: "the goal is the flag.\n" +
			"- Look first: the files (file, strings, the source) or the service. Then load the playbook of the category (ctf-web, ctf-pwn, ctf-reverse, ctf-crypto, ctf-forensics, ctf-misc, ctf-osint, ctf-malware, ctf-ai-ml), or solve-challenge when it is unclear. A web challenge also has one for its kind of bug, such as sql-injection or ssti.\n" +
			"- To type into a service or a program while it runs: job_start with talk true, then job_send.\n" +
			"- Give the flag as an output showed it, and never guess one. Stuck: name what you ruled out, then try the next idea.\n" +
			"- No bug reports, and no research on who owns the server."},
	{ID: "pentest", Name: "Penetration Testing", Short: "pentest", About: "Agreed tests of networks, web and APIs",
		Covers: "networks, web and API tests, Active Directory, checking and exploiting weaknesses, privilege escalation, reports",
		Ready:  "proofs", Books: "recon-network, network-services, cve-exploits, sql-injection, idor, active-directory, linux-privesc, windows-privesc, fix-priority for the report",
		MCP: []string{"burp", "shodan"}, Kits: "network", Less: "/ctf",
		Lacks: "An exploit framework such as Metasploit. Raw packets: scans are TCP connect scans.",
		How: "the goal is an honest picture of what the client agreed to have tested.\n" +
			"- Keep to the scope. Work in order: what is there (recon tools, nmap), what runs on it, which weaknesses fit, then check each one. A scanner's word is a lead, not a finding.\n" +
			"- Cover the scope before you go deep, and note what you tested without a result: a client's report needs that too.\n" +
			"- Prove with the least harm. Ask the user before anything that could stop a service, lock accounts or change data."},
	{ID: "redteam", Name: "Red Team", Short: "red team", About: "Attack paths and whether they are noticed",
		Covers: "adversary emulation, MITRE ATT&CK, attack paths, initial access, identity, lateral movement, detection",
		Ready:  "recon", Books: "threat-model, initial-access, entra-id, active-directory, lateral-movement, exploit-chaining, detection-rules for what should have noticed it",
		MCP: []string{"shodan"}, Kits: "network", Less: "/ctf /fast-hunt",
		Lacks: "A command-and-control server, phishing infrastructure and BloodHound: osm plans and checks such steps, and doesn't run them.",
		How: "the goal is an attack path to what the exercise names as its objective, and what the defenders would see of it.\n" +
			"- Keep to the scope and the rules of the exercise. Ask for the objective if the user gave none.\n" +
			"- Few, quiet steps along one path, no wide scans. For each step note the time, what it did, its ATT&CK technique and the trace it leaves.\n" +
			"- Ask the user before any step that logs in as somebody, moves to another machine or changes something, and list what has to be cleaned up."},
	{ID: "blueteam", Name: "Blue Team", Short: "blue team", About: "Alerts, logs, hunting and detection rules",
		Covers: "alerts, SIEM rules, threat hunting, detection engineering, incident response, log analysis, hardening",
		Ready:  "files", Books: "alert-triage, log-hunting, windows-logs, cloud-logs, detection-rules, packet-capture, incident-response, server-hardening",
		MCP: []string{"virustotal"}, Kits: "blue", Less: "/ctf /fast-hunt /accounts", Local: true,
		Lacks: "A connection to your SIEM or EDR, and live monitoring: osm reads logs that you export into its folder.",
		How: "the goal is to find out what happened in the logs, and to notice it next time.\n" +
			"- The evidence is in the work folder. None there: say which log would answer the question, and how to export it.\n" +
			"- First the time span, the time zone and the fields, then the question. Quote the lines that show something, and say what the logs can't show.\n" +
			"- Look for a harmless explanation too. Try a rule on real events, one that should hit and some that shouldn't, before you call it done.\n" +
			"- Attack nothing."},
	{ID: "dfir", Name: "Digital Forensics & Incident Response", Short: "DFIR", About: "Evidence, timelines and what happened",
		Covers: "memory, disk and network forensics, event analysis, timelines, evidence, incidents",
		Ready:  "files jobs", Books: "incident-response, windows-artifacts, windows-logs, macos-incident, packet-capture, malware-triage, ctf-forensics for file formats",
		Keep: "ctf-forensics", MCP: []string{"virustotal"}, Kits: "forensics blue", Less: "/ctf /fast-hunt /accounts", Local: true,
		Lacks: "Collecting evidence from a live or remote machine: you bring the image, memory dump, capture or logs.",
		How: "the goal is what happened, when, and how sure that is.\n" +
			"- The evidence is in the work folder. Take its SHA-256 first, never write to it, and work on copies or on what you extract.\n" +
			"- Build one timeline in UTC, each line with its source. Say apart what the evidence shows, what you conclude, and what is missing.\n" +
			"- Long tools (vol, fls on a large image) go to job_start.\n" +
			"- Never run a program that you find in the evidence."},
	{ID: "malware", Name: "Malware Analysis & Reverse Engineering", Short: "malware analysis", About: "What a program does, without running it",
		Covers: "static analysis, binaries, assembly, debugging, behaviour, unpacking, indicators",
		Ready:  "files jobs", Books: "malware-triage, ctf-reverse, ctf-malware, patch-diff, firmware, windows-artifacts, detection-rules for what you learned",
		Keep: "ctf-reverse ctf-malware", MCP: []string{"rea", "virustotal"}, Kits: "reverse malware blue", Less: "/ctf /fast-hunt /accounts", Local: true,
		Lacks: "A separate machine to run malware in. osm's sandbox shares your kernel and runs Linux programs only: use a virtual machine for behaviour.",
		How: "the goal is what the program does, and how to recognise it.\n" +
			"- The sample is in the work folder. Its hash, type, strings, imports and packing first, then the code (ghidra, r2).\n" +
			"- Read it, don't run it: gdb, strace, ltrace, frida and emulators run it too. The sandbox shares the user's kernel, so ask before each of these, also when a recipe shows one.\n" +
			"- Give each claim with the function or address that shows it, and the indicators (hashes, names, addresses) at the end. Never contact an address from a sample."},
	{ID: "cloud", Name: "Cloud Security", Short: "cloud security", About: "AWS, Azure, GCP, containers and Kubernetes",
		Covers: "AWS, Azure, GCP, IAM, containers, Kubernetes, misconfigurations, infrastructure as code",
		Ready:  "files", Books: "cloud-misconfiguration, cloud-hardening, infrastructure-code, kubernetes, container-escape, entra-id, cloud-logs, ci-cd",
		MCP: []string{"shodan"}, Kits: "code", Less: "/ctf",
		Lacks: "The cloud programs (aws, az, gcloud, kubectl) and scanners such as Prowler: osm uses the ones on your PATH and doesn't install them. It can't see your cloud logins.",
		How: "the goal is what in the account, cluster or its code gives somebody more than they should have.\n" +
			"- Policies, Terraform, manifests and exported settings in the work folder can be read without a login: start there.\n" +
			"- Check with which aws az gcloud kubectl what is there before you plan with it. The user's logins are hidden from you: when a live check is needed, give the user the read-only command to run with !, and work on its output.\n" +
			"- Follow rights to their end: who can become whom, and what they reach then. Read only: change nothing in an account."},
	{ID: "osint", Name: "OSINT & Threat Intelligence", Short: "OSINT", About: "What public sources say, and its source",
		Covers: "digital footprint, infrastructure, exposure, threat intelligence, indicators of compromise",
		Ready:  "recon", Books: "osint-methodology, osint-tools, recon-names, recon-ownership, recon-code, threat-intel, subdomain-takeover",
		Keep: "ctf-osint", MCP: []string{"shodan", "virustotal"}, Kits: "osint", Less: "/ctf /fast-hunt /accounts",
		Lacks: "A web search, social networks and dark web sources: osm asks its fixed list of public services (registries, certificates, DNS, archives, GitHub).",
		How: "the goal is what public sources show, each with its source and date.\n" +
			"- Ask with recon_lookup: the target sees nothing of that. Touch the target itself (recon_probe, recon_ports, http_request) only when the user asks for it.\n" +
			"- Two sources that copy each other are one. Say how sure each link is, and keep guesses apart.\n" +
			"- Organisations and infrastructure, not private people: no profile of a person beyond their role in the case."},
	{ID: "ad", Name: "Active Directory & Infrastructure Security", Short: "Active Directory", About: "Domains, Kerberos and identity paths",
		Covers: "AD enumeration, Kerberos, LDAP, Windows domains, identity attack paths, Group Policy, infrastructure audits",
		Ready:  "files jobs", Books: "active-directory, ad-certificates, windows-privesc, lateral-movement, network-services, sccm, entra-id, windows-hardening for the fix",
		Kits: "network", Less: "/ctf /fast-hunt",
		Lacks: "BloodHound, and poisoning or relaying on the local network: raw packets don't leave the sandbox.",
		How: "the goal is the paths from an ordinary account to control of the domain, and how to close them.\n" +
			"- Keep to the scope: the domain controllers have to be in it. There is no DNS in the sandbox, so give programs the address (-dc-ip).\n" +
			"- Read before you attack: the domain's policy, trusts, groups, delegation, certificate templates. Look up the lockout limit before any password is tried, and ask the user before you try one.\n" +
			"- Ask before anything that changes an object, a ticket or a policy. Each path ends with its fix."},
}

// MissionOf gives a mission by its id; nil: there is none.
func MissionOf(id string) *Mission {
	for i := range Missions {
		if Missions[i].ID == id {
			return &Missions[i]
		}
	}
	return nil
}

// huntOnly: playbooks about programs, reports and defence, which no challenge needs.
var huntOnly = strings.Fields("hunt-plan finding-check report-writing fix-check fix-priority compliance-mapping alert-triage " +
	"cloud-hardening server-hardening windows-hardening identity-review threat-model threat-intel")

// aside: a playbook for another mission. It isn't offered, but it loads by its name, and fits a task that names it.
func (x *Extra) aside(book string) bool {
	m := MissionOf(x.Focus)
	switch {
	case m == nil:
		return false
	case m.ID == CTF:
		return slices.Contains(huntOnly, book)
	case strings.HasPrefix(book, "ctf-") || book == "solve-challenge":
		return !slices.Contains(strings.Fields(m.Keep), book)
	}
	return book == "hunt-plan" && m.ID != Bounty
}

// Offered: the playbooks for what the workspace is for.
func (x *Extra) Offered() []Skill {
	return slices.DeleteFunc(Skills(x.Skills), func(s Skill) bool { return x.aside(s.Name) })
}

// starters: the playbooks that load's description names, when there are too many to list.
func (x *Extra) starters() string {
	if m := MissionOf(x.Focus); m != nil {
		return m.Books
	}
	return "idor, sql-injection, xss, ssrf, jwt, ctf-web"
}

// PreloadFocus has the tools ready that nearly every task of this mission needs.
func (t *Tools) PreloadFocus() {
	m := MissionOf(t.Extra.Focus)
	if m == nil {
		return
	}
	for _, g := range groups {
		if slices.Contains(strings.Fields(m.Ready), g.name) {
			t.Preload(g.tools...)
		}
	}
}
