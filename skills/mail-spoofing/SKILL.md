---
name: mail-spoofing
description: "Can strangers send mail in a domain's name? SPF, DKIM, DMARC, MTA-STS by DNS. Use when asked to review a domain's mail protection, or whether spoofing counts. Received mails: phishing-mail."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Can somebody send mail as this domain?

Only DNS. osm's box may have no dig: then python3 with dnspython, or the user runs them.

1. dig +short MX D ; dig +short TXT D ; dig +short TXT _dmarc.D ; dig +short TXT _mta-sts.D ; dig +short TXT _smtp._tls.D
2. SPF (v=spf1)
   - none, or two records = no protection. +all or ?all = everybody. ~all and -all are both fine when DMARC enforces.
   - More than 10 lookups (include, a, mx, redirect, exists, counted through all includes) or an include that doesn't exist = error, so it protects nothing. Follow each include.
   - An include of a big sender (sendgrid, amazonses, mailgun) lets in everybody who has an account there, as far as SPF goes. An include or address that nobody owns any more: recon-ownership, subdomain-takeover.
   - SPF looks at the envelope, not at the From that people see. Only DMARC ties them together.
3. DKIM: dig +short TXT SELECTOR._domainkey.D for the selectors in a real mail (s=), else google, selector1, selector2, k1, s1, default, mail. "Not found" means only "not under these names". RSA below 1024 bits is weak. t=y = testing.
4. DMARC
   - none, p=none, two records, or a broken line: spoofed mail arrives.
   - sp=none with p=reject: subdomains are open, also invented ones. Without sp they follow p. pct below 100: only part.
   - rua: does anybody get the reports? The address at another domain needs D._report._dmarc.OTHER.
5. Domains that send no mail still need v=spf1 -all and v=DMARC1; p=reject.
6. Lookalike domains are another matter: recon-names.

Is it a finding? For the owner: yes, as hardening. In a bounty nearly always out of scope: read the rules. What counts is a spoofed mail in the inbox of your own box (Gmail, Outlook), with its Authentication-Results, sent only with leave.
Don't send to other people.

Fix, in steps: p=none with rua, read reports until all real senders are aligned, quarantine, then reject. Going straight to reject loses real mail.
