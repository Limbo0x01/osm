---
description: robots.txt Disallow leaks a hidden, unauthenticated path that serves the flag
learned: true
kind: disallow-robot
date: 2026-12-20
---

# robots-txt-disallowed-hidden-path

## Signs

- Root `GET /` returns a minimal placeholder page with no links, forms, or JS.
- No auth challenge: no cookies, tokens, redirects, or `401`/`403` on the root.
- `GET /robots.txt` returns `200` and lists `Disallow:` entries that appear nowhere in the HTML.
- Server is a plain static handler (e.g. `BaseHTTP`), suggesting a file-per-route layout.

## Steps

1. `GET HOST/` — confirm the public page is a decoy with nothing to follow.
2. `GET HOST/robots.txt` — collect every `Disallow: /<PATH>` entry verbatim.
3. `GET HOST/<PATH>` for each entry, unauthenticated, no headers — read the body.

## Dead ends

- Guessing/fuzzing paths from the root HTML first — there is nothing to guess from; `robots.txt` gives the path directly.
- Assuming `Disallow` means blocked or auth-gated — it is only a crawler hint; the path often answers `200` with no credentials.
- Trying logins, tokens, or header tricks before fetching the disallowed path raw.

## Proof

- The disallowed path returns `200` and a body distinct from `/` (e.g. an `admin` heading), not a redirect or error page.
- The fetched path matches a `Disallow:` line in `robots.txt` exactly.
- Body contains `FLAG{...}` inline — a false positive is just the root placeholder or a `404` page with no flag.
