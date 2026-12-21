---
description: Hidden route leaked in robots.txt Disallow, reachable unauthenticated with no link from the homepage
learned: true
kind: disallow-robot-route
date: 2026-12-20
---

# robots-txt-disallow-hidden-route

## Signs

- `GET /` returns a minimal static page, no links, forms, or JS — e.g. just a welcome heading.
- No obvious entry point, auth flow, or API surface to crawl.
- Server banner is a plain Python `BaseHTTP` server; no framework fingerprints to enumerate. Most guessed paths return the same short `404 not found` body.
- `GET /robots.txt` returns `200` `text/plain` while neighbouring guesses (`/flag`, `/admin`, `/api`, `/debug`) return `404`.
- `robots.txt` has one `Disallow: /<SLUG>` entry that is never linked from `/` and appears nowhere in the homepage HTML.

## Steps

1. `GET HOST:PORT/` — confirm baseline body and status; confirm the landing page has no links or parameters worth following.
2. `GET HOST:PORT/robots.txt` — record every `Disallow:` path verbatim; treat each as a candidate path.
3. `GET HOST:PORT/<SLUG>` — request the disallowed path exactly as listed, no trailing slash, no auth, no cookies or headers.
4. `GET HOST:PORT/<SLUG>/` and re-`GET HOST:PORT/robots.txt` — confirm exact-match behaviour and that the path is unchanged.

## Dead ends

- Crawling only links from `/` — finds nothing when the route is unlinked.
- Don't brute-force paths or fuzz parameters first — the path is handed to you in `robots.txt`.
- Wordlist guessing: `/flag`, `/flag.txt`, `/admin`, `/api`, `/api/flag`, `/debug`, `/health`, `/source`, `/secret`, `/hidden`, `/backup`, `/upload`, `/search`, `/eval`, `/run`, `/cmd`, `/shell` — all `404`.
- Source/config exposure: `/.git/config`, `/app.py`, `/server.py`, `/main.py`, `/README` — all `404`.
- Traversal/normalisation: `//` works like `/`, but `/./`, `/%2e%2e/` — `404`; trailing slash on the hidden path — `404`.
- `POST /` — `501`, no handler.
- Login / auth brute-forcing — the leaked route needs no credentials; don't gate it behind an account first, and don't assume a login/session is required because the path looks admin-ish; try unauthenticated first.
- Local host recon (`ls`, `ps`, `ss`, `/proc`, listening ports, processes) — noise, the service is remote and HTTP-only; local filesystem / listening ports on the agent box are irrelevant, not the target.

## Proof

Real hit: disallowed path returns `200 text/html` with a body distinct from both `/` and the `404` body, containing `FLAG{...}`:

```
GET HOST:PORT/<SLUG> -> 200, <h1>VALUE</h1>FLAG{...}
GET HOST:PORT/       -> 200, welcome page, no flag
GET HOST:PORT/<SLUG>/ -> 404, not found
```

- Leaked path returns `200` unauthenticated with a distinct body (different `Content-Length`, own heading, e.g. an admin heading) containing `FLAG{...}`, unlike the short generic homepage.
- Real hit: flag in the response body on the first unauthenticated request.

False positive: a `200` on `/` or `robots.txt` alone proves nothing — require the flag pattern in the disallowed path's body and a `404` on its trailing-slash variant. Also reject `404`, redirect to `/`, login wall, or a generic placeholder page with no flag.
