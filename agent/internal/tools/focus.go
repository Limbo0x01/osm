package tools

import (
	"slices"
	"strings"
)

// What a workspace is for. Without a workspace it is "", and everything is offered.
const (
	Bounty = "bounty"
	CTF    = "ctf"
)

// huntOnly: playbooks about programs, reports and defence, which no challenge needs.
var huntOnly = strings.Fields("hunt-plan finding-check report-writing fix-check fix-priority compliance-mapping alert-triage " +
	"cloud-hardening server-hardening windows-hardening identity-review threat-model threat-intel")

// aside: a playbook for the other use. It isn't offered, but it loads by its name, and fits a task that names it.
func (x *Extra) aside(book string) bool {
	switch x.Focus {
	case Bounty:
		return strings.HasPrefix(book, "ctf-") || book == "solve-challenge"
	case CTF:
		return slices.Contains(huntOnly, book)
	}
	return false
}

// Offered: the playbooks for what the workspace is for.
func (x *Extra) Offered() []Skill {
	return slices.DeleteFunc(Skills(x.Skills), func(s Skill) bool { return x.aside(s.Name) })
}

// starters: the playbooks that load's description names, when there are too many to list.
func (x *Extra) starters() string {
	switch x.Focus {
	case Bounty:
		return "hunt-plan to choose what to test, idor, sql-injection, xss, ssrf, jwt, finding-check before a report"
	case CTF:
		return "solve-challenge when the category is unclear, ctf-web, ctf-pwn, ctf-reverse, ctf-crypto, ctf-forensics, ctf-misc, sql-injection"
	}
	return "idor, sql-injection, xss, ssrf, jwt, ctf-web"
}

// PreloadFocus has the tools ready that nearly every task of this use needs.
func (t *Tools) PreloadFocus() {
	want := map[string]string{Bounty: "proofs", CTF: "jobs"}[t.Extra.Focus]
	for _, g := range groups {
		if g.name == want {
			t.Preload(g.tools...)
		}
	}
}
