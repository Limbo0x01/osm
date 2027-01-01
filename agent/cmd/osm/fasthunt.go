package main

import (
	"fmt"
	"strings"

	"osm/internal/scope"
	"osm/internal/term"
)

// fastHunt is /fast-hunt DOMAIN [wishes]: a quick pass with tools, where /recon investigates.
func (c *chat) fastHunt(arg string) {
	domain, wishes, _ := strings.Cut(strings.TrimSpace(arg), " ")
	domain = strings.TrimSuffix(strings.ToLower(domain), ".")
	if domain == "" && c.line.Text() == "" && len(scopeDomains(c.cfg.Scope)) > 0 {
		c.say(term.Yellow, "which domain? Enter takes the marked one, or type it")
		c.line.Set("/fast-hunt ")
		return
	}
	if !strings.Contains(domain, ".") {
		c.say(term.Dim, "/fast-hunt DOMAIN [wishes], e.g. /fast-hunt acme.test only XSS (the domain must be in the scope)")
		return
	}
	sc, err := scope.Parse(c.cfg.Scope)
	if err != nil || sc.CheckURL("https://"+domain+"/") != nil && sc.CheckURL("https://www."+domain+"/") != nil {
		c.say(term.Red, fmt.Sprintf("%s is outside the scope %s (/scope %s *.%s to allow it)", domain, c.cfg.Scope, domain, domain))
		return
	}
	if err := c.extra.OpenRecon(domain); err != nil {
		c.say(term.Red, err.Error())
		return
	}
	c.show(domain)
	defer func(n int) { c.steps = n }(c.steps) // the user's /steps holds again afterwards
	c.steps = max(c.steps, reconSteps)
	c.job(fastHuntTask(domain, strings.TrimSpace(wishes)))
}

func fastHuntTask(domain, wishes string) string {
	t := fmt.Sprintf(`Fast hunt on %[1]s: a quick pass with tools, no full investigation. Stay in the scope and go in this order.
1. recon_lookup (get it with load) subdomains "%[1]s subfinder", then recon_probe what is in the scope, the most telling names first: login, admin, api, dev, test, staging.
2. recon_lookup archive %[1]s. Its osm-params.txt lists old addresses with parameters on the hosts that answered, the best first.
3. Test, one kind of bug at a time, the likeliest addresses first:
   - known issues: the nuclei tool on the live hosts.
   - SQL injection, commands, templates, reading files: prove_injection.
   - XSS: prove_xss where a value comes back in the page; guess_xss_params on the likeliest pages that show no parameters, and prove_xss its leads. If dalfox is installed, for up to 10 more: it sends about 750 requests for each address, so in the background with job_start: head osm-params.txt | dalfox pipe --only-poc r,v --silence --no-color --skip-mining-all --skip-bav --worker 1 --delay 100. Prove its hits with prove_xss. On a live page address, xss_spots checks its path segments and headers for reflection in about nine requests. osm remembers prove_xss attempts in the workspace: do not repeat one it refuses as already tried, move to untried spots.
   - SSRF: prove_callback on parameters that take an address or a path. Open redirect: the same parameters; curl -sI shows where Location leads.
   - access control on addresses with ids, if there are test accounts.
4. No guessing of passwords, no copying of data, nothing that changes something. Stop at the proof.
Report each proven bug with its proof, then in a few lines what was tested and what was left out.`, domain)
	if wishes != "" {
		t += "\nAlso: " + wishes
	}
	return t
}
