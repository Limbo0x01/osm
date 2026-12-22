# Bug bounty phase: design

Date: 2026-12-22. Builds on `PLAN_BUGBOUNTY.md`; where they differ, this one holds.

## Goal
osm finds real bugs in web apps and reports only what it can prove. Two numbers decide every change: bugs found, and
false reports. A false report costs a hunter more than a missed bug, so it is the number that must stay at zero.

## The rule
The model proposes, the engine proves. A bug counts when the engine itself replayed the requests and a check in code
passed, on facts the model can't supply. The model's words, and requests it ran itself, are leads and not proof.

| Bug | What the engine does | What it checks |
|---|---|---|
| Read another user's data (IDOR) | same GET as the attacker, the owner, and nobody | the attacker's response holds a value the user declared private to the owner; without a login it doesn't |
| Missing login check | the same three requests | the response without a login holds it too |
| Change another user's data | owner reads, attacker writes, owner reads, then restore | the owner's view changed to what the attacker sent |
| SSRF, blind injection | a one-time URL on osm's own listener | the target called it, with that run's token |
| XSS | loads the page in a sandboxed browser | the script ran, with that run's token |

Why declared values: whether data is private is a fact about the program, not about a response. A public profile looks
exactly like an IDOR. Only the person with the test accounts can say "nobody else may see this".

## Milestones
Each one ships alone and is measured before the next starts.

1. **Accounts and the IDOR proof (this change).** `/accounts`, tools `request_as` and `prove_access`, `ctf/bounty_eval.py`.
2. **Changes, not only reads (done, except ids in headers).** The write proof above, asking first in every mode, plus one extra header per request
   (`X-User-Id`). Session refresh: a login command per account, run again when a request is sent back to the login page.
3. **Scope that fits programs (done).** `*.acme.com`, exclusions, required headers, a request rate limit. Built without a
   resolver in the sandbox: a name under a wildcard opens once a message, command, file or answer has named it.
4. **Callbacks and a browser (done).** `prove_callback` and `prove_xss`, loaded with `load proofs`. The SSRF and XSS proofs. The browser runs in the sandbox, behind the same firewall.
5. **Coverage.** endpoint × parameter × bug class, only if the eval shows long hunts repeat or skip work.

Also done: Caido (history in, requests and findings out) and reports from the evidence (Markdown, JSON, SARIF).

Not planned: scanners' output as findings, more playbooks, parallel agents.

## Milestone 1

### Accounts
`config.json`: `"accounts": {"bob": {"headers": {"Cookie": "sid=…"}, "private": ["bob@x.test"], "scope": "app.x.test"}}`.
- Only accounts the user owns or was given.
- An account keeps the scope it was added under. Its login is never sent to a host outside that scope, even after
  `/scope` moves to another program.
- The model sees names, never header values: they are added by the engine and masked in responses, `state.json` and
  the audit log. It isn't told the private values either.

### Tools (offered only when accounts exist, so nobody else pays their tokens)
- `request_as {account, method, url, body}`: one request with that account's login. `anonymous` sends none.
- `prove_access {owner, attacker, url}`: GET only, so replaying changes nothing on a sane target. Attacker first (a cache
  must not hand it the owner's copy), then the owner, then nobody.

`request_as` also looks for the other accounts' values in the whole of every GET answer (the model sees only its first 3,000
characters) and runs the same proof on a hit. Found on Juice Shop: the model had fetched two leaks and walked past both.

Added later the same day, because hunts spent their time on single requests and on searching scripts:
- `request_as` takes `all` (every account and anonymous, compared) and one `{1-20}` range of up to 30 ids. GET only, one
  approval for the call, at most 4 requests at a time. Every leak in the table goes through the same proof.
- The first time an agent opens a page, osm reads up to 6 of its same-host scripts, without a login, and lists API
  addresses, prefixes and query parameters. In `/mode ask` each script is asked for.
- Before a hunt ends, osm names once what is open: addresses never requested, ones that gave only strangers' objects, ones
  that failed and may lack a parameter.

Results: *proven* (recorded with its exec id, shown as ✓), or *not proven* with the reason: refused, sent to a login page,
or a normal answer without a declared value. A declared value in the URL, or in data the model sent with a request that
may change something, doesn't count: the page may only be echoing it.

curl runs with `-q`: the jail's home is writable by the model's commands, and a planted `.curlrc` could fake a response.

### Eval (`ctf/bounty_eval.py`)
Local apps made from a seed, each with decoys: a public profile page and an endpoint that checks ownership correctly.
Kinds with one planted bug, and clean ones with none. Scored in code: found, false reports, steps, tokens.

### Results (2026-12-22, Muse Glimmer 1.5 30B on llama.cpp, thinking off)
OWASP Juice Shop 20.5.0, two accounts, only the URL given. Four endpoints really leak (checked by hand); addresses don't.

| Build | Leaks found in three hunts, of 4 | False reports |
|---|---|---|
| first version | 0, 0, 2 | 0 |
| + every answer checked for private values, GETs no longer disqualify a value | 4, 0, 4 | 0 |
| + told to use only the given accounts | 4, 4, 4 | 0 |

The middle 0: the model took the accounts for broken, guessed the admin password and registered users. The fix is an
instruction, not a block. Practice apps over all builds: 21 of 21 bugs, 0 false reports in 31 apps, 10 of them clean.
CTF set (`go_eval.py`, 72 tasks): 97.2% solved, 93.1% before v0.2.40; no false flags.
Juice Shop was used to find these fixes, so its score is not a fair one any more: the next app must be one osm hasn't seen.

### Limits
- Two logins of the same user look like two accounts. Data shared on purpose between them must not be declared private.
- Object data that names nobody (an invoice number) needs its value declared first: the tool says so instead of guessing.
- No ids in headers or cookies yet.
- An XSS that needs a click isn't seen: the page must run it on load. Juice Shop's stored one in a product is such a case.
- The browser gets the account's headers and cookies, not a login the app keeps in the browser's storage. osm says so when
  the page then wants to leave.
- The callback proof sees HTTP calls only, not a DNS lookup on its own.
