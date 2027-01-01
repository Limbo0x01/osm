---
name: subdomain-takeover
description: "Subdomain takeover testing. Use when a DNS name points at a service nobody holds any more: a dangling CNAME, NS or address, or a provider's 'no such site' page."
metadata:
  user-invocable: "true"
  credit: "written for osm, with ideas from Claude-BugHunter by Sachin Sharma (CC BY 4.0), see LICENSES"
---

# Subdomain takeover

Find it
1. Names: playbook recon-names, or the user's /recon map. Then for each name its CNAME, NS and address:
   dig +short CNAME NAME; dig +short A NAME; dig NS NAME
2. Suspects: a CNAME whose target gives NXDOMAIN; a CNAME to a provider that answers with "not here"; an NS whose zone
   nobody serves (SERVFAIL); a cloud address that isn't theirs any more.
3. What the provider says for a name that nobody holds:
   GitHub Pages "There isn't a GitHub Pages site here"     S3 "NoSuchBucket" (the bucket's name is the host name)
   Fastly "Fastly error: unknown domain"                   Heroku "No such app"
   Azure: NXDOMAIN for *.azurewebsites.net, *.cloudapp.azure.com, *.trafficmanager.net
   A CNAME's own domain can have expired too: whois the domain at its end.
   nuclei -t http/takeovers/ finds many; each hit still needs the check below.
4. Can it really be claimed? Many providers now want proof of the domain, or give out random names, and then the same
   text means nothing. Look the provider up in the list "can-i-take-over-xyz" and in its own documentation.

Claiming
- Only the user can do that, with an account of theirs, and only if the program's rules allow it. Name the provider, the
  exact resource and the region, and stop there.
- After a claim: one harmless page with a text that names the researcher, at a path nobody guesses. No login form, no
  scripts, no cookies collected, no mail. Keep it until the program has fixed the DNS, then let go.

What it gives (look before you rate it)
- Cookies for .acme.com reach the host. Is it in the main app's CORS list, CSP, OAuth redirect_uri or postMessage checks?
  Can it receive mail (MX)? Is a script loaded from it?

Proof
- The DNS answer, the provider's answer, and your page under their name; without a claim: the provider's page that says
  the name is free, and then call it "likely", not proven.

Do not report
- A 404 or a parked page alone. NXDOMAIN for the name itself (there is no record that dangles).
- A provider where the name can't be claimed by another customer.
