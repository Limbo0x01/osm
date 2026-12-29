package main

import (
	"fmt"
	"strings"

	"osm/internal/scope"
	"osm/internal/term"
)

// /fast-hunt DOMAIN: the quick chain in one command — subfinder alone for subdomains, which of them answer,
// ParamSpider's parameter addresses, then a tool per bug class on those parameters instead of hand-testing.
func (c *chat) fastHunt(arg string) {
	f := strings.Fields(arg)
	if len(f) == 0 {
		c.say(term.Dim, "/fast-hunt DOMAIN, e.g. /fast-hunt acme.test (the domain must be in the scope)")
		return
	}
	// Leading domain-like words are targets, hunted one after another; the rest is wishes.
	var domains []string
	for len(f) > 0 && strings.Contains(f[0], ".") {
		domains = append(domains, strings.TrimSuffix(strings.ToLower(f[0]), "."))
		f = f[1:]
	}
	if len(domains) == 0 {
		c.say(term.Dim, "/fast-hunt DOMAIN, e.g. /fast-hunt acme.test (the domain must be in the scope)")
		return
	}
	sc, err := scope.Parse(c.cfg.Scope)
	for _, domain := range domains {
		if err != nil || sc.CheckURL("https://"+domain+"/") != nil && sc.CheckURL("https://www."+domain+"/") != nil {
			c.say(term.Red, fmt.Sprintf("%s is outside the scope %s (/scope %s *.%s to allow it)", domain, c.cfg.Scope, domain, domain))
			return
		}
	}
	if err := c.extra.OpenRecon(domains[0]); err != nil {
		c.say(term.Red, err.Error())
		return
	}
	if ms := missing(true); len(ms) > 0 {
		c.say(term.Yellow, "fast-hunt finds less without "+strings.Join(ms, ", ")+": /install-tools installs them")
	}
	c.steps = max(c.steps, 40*len(domains))
	c.job(fastHuntTask(domains, strings.Join(f, " ")))
}

func fastHuntTask(domains []string, wishes string) string {
	var t string
	for _, domain := range domains {
		t += fmt.Sprintf(`Fast hunt on %s, in this order, staying inside the scope:
1. Subdomains, quick: recon_lookup subdomains with "%s subfinder" so only subfinder runs.
2. Alive hosts: probe what it found (recon_probe, or httpx on ~/recon-names.txt) and keep the ones that answer, most interesting first (login, admin, test, dev, staging, api, jenkins, grafana).
3. Parameters: recon_lookup params %s, which leaves the archived addresses with parameters in ~/recon-params.txt. Keep only addresses on alive hosts.
4. Test those parameters with tools, not by hand, one bug class at a time:
   - XSS: dalfox file ~/recon-params.txt --only-poc r,v --silence, then prove a hit with prove_xss.
   - SQL injection: sqlmap on the likeliest addresses (id-like parameters first), --batch, and prove_injection where it fits.
   - SSRF and open redirect: parameters that take a URL or path (url, redirect, next, callback, file, path), proved with prove_callback or a redirect to a host you control in the scope.
   - LFI/path traversal and command injection: file-like parameters, proved with prove_injection.
   - IDOR: numeric ids, only with the test accounts if any are set.
   - nuclei on the alive hosts for known issues.
5. Keep the request rate reasonable, do not brute force credentials, and stop at proof: no dumping data, no changing anything.
Report each confirmed bug with its proof, then a short list of what was tested and found clean.
`, domain, domain, domain)
	}
	if len(domains) > 1 {
		t = fmt.Sprintf("Fast hunt on %d targets, one after another, finishing each before the next: %s.\n\n", len(domains), strings.Join(domains, ", ")) + t
	}
	if wishes != "" {
		t += "\nAlso: " + wishes
	}
	return t
}
