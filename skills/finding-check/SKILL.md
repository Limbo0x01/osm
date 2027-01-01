---
name: finding-check
description: "Check a finding before it is reported. Use when something looks like a bug and you must decide: real, in scope, worth sending, a duplicate, or a false positive."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Is it worth sending?

Go through these in order. The first "no" ends it: note it as a lead, and go on hunting.

1. Does it happen again? From a fresh login, in a new session, twice, without your proxy or your browser's extensions.
2. Is it the bug and not something like it?
   - Another user's data: is it really theirs, and not your own, a sample, or public anyway? Look at it without a login too.
   - A 200 may hold an error page. A delay may be a slow server: measure five times with and five times without.
   - Your text in the page is no XSS until it runs. A callback may come from a mail scanner or a link preview: whose address is it?
   - A version number is no CVE: distributions fix old versions without changing the number.
3. Who is harmed, and how? Finish this sentence: "An attacker who has ___ can ___, and the victim loses ___". If the attacker needs
   the victim's password, device or network first, they mostly have won already.
4. In scope? The host, the kind of bug, and the way you found it. Read the list of what they don't take again.
5. Is it known? Their changelog, published reports, and your own earlier ones. In osm with HackerOne connected, search there.
6. Is it meant to be so? Look in their help pages and API documentation.
7. Would you still send it if it paid nothing? If not, it is probably noise.

Mostly refused alone, often good as one link of a chain (exploit-chaining)
- Missing headers, cookie flags, SPF or DMARC, versions, error texts, self-XSS, logout CSRF, an open redirect, user names that can be
  guessed by the answers, no rate limit on something harmless, CORS without a login's data, a blind SSRF that only does DNS.

Severity, honestly
- Count what you showed, not what would be nice. One record that you can read one by one for everybody is serious; one record whose id
  nobody can know is not.

Result: one line with "send", "chain first", or "drop", and the number of the question that decided it.

## Also: two false proofs
- Shown only with a changed return value, patched memory, under a debugger or as root: say "simulated", and repeat it on the unchanged target with an attacker's rights.
- "400 field required" without a login doesn't prove that the login is missing: send the smallest valid body. 401 then means there is no hole.
