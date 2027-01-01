---
name: client-side-path-traversal
description: "Client-Side Path Traversal (CSPT) testing. Use when front-end JS builds a fetch/XHR URL path from a param you control (newsId, next, file) without encoding it."
metadata:
  user-invocable: "true"
---

# Client Side Path Traversal (CSPT)

## Shortcut
Find a front-end `fetch`/`axios` call whose URL path includes your input unencoded (e.g. `/api/items/<input>`). Inject `../` to redirect that authenticated request to another endpoint. Then either land on a reflected-JS sink (CSPT->XSS) or on a state-changing API that the front-end auto-signs with the CSRF token (CSPT->CSRF, defeats SameSite/token). Use the DevTools network tab or Eval Villain to spot the sink.

## Detection
- Grep JS for `fetch("/api/.../" + userInput)` / template literals building a path from params or URL fragments.
- Put `../../x` in the source param, watch the Network tab: if the actual request path changed, it's CSPT.

- `encodeURIComponent` leaves `..` alone: a value that is only `..` still climbs one step.
- A router often decodes a route parameter once: `..%2f` in the page's address becomes `../` in the fetch. In the fetch itself `%2e%2e/` climbs, `..%2f` doesn't (only if the server decodes it).

## Payloads
Redirect the fetch path:
```
?newsitemid=../pricing/default.js?cb=alert(document.domain)//   # -> CSPT to XSS sink
?next=../../../../api/v4/caches/invalidate                      # -> CSPT to POST CSRF sink
/signup/invite?inviteCode=123/../../../cards/<uuid>/cancel?a=   # real-world
```
Mattermost CSPT2CSRF (POST sink, CVE-2023-45316):
```
/<team>/channels/name?telem_run_id=../../../../../../api/v4/caches/invalidate
```

## Bypasses
- WAF strips `../`: use encoded (`%2e%2e%2f`, `..%2f`), double-encoded, or mixed-level encoding (Matan Berson).
- Need a specific sink: enumerate reflected-input endpoints (JSONP, JS files with a reflected `cb`) to land XSS; enumerate GET/DELETE state-changers for CSRF.
- An open redirect on the API's host is a good landing place: fetch follows it to your server, and your JSON (sent with `Access-Control-Allow-Origin`) is used as the answer. The page's CSP `connect-src` must allow it.
- File-upload content can act as the traversal source too.

## Escalation & Impact
- CSPT->XSS: full XSS with the victim's session (session theft, ATO).
- CSPT->CSRF: works *with* anti-CSRF tokens and `SameSite=Lax`, supports GET/PATCH/PUT/DELETE, 1-click. Body isn't controllable — pick a sink that needs no body (cache invalidate, toggle, delete).

## Proof
- The Network tab: the request went to the other endpoint, with the victim's login. Then the effect: a script that ran, or a harmless change in your second account after one click on your link.

## Do not report
- A changed path that only gives a 404, with no endpoint to reach. Say it is a lead and look for one.
- Input that is used only after the `?`, or that comes out encoded.

## Tools
- [CSPTBurpExtension](https://github.com/doyensec/CSPTBurpExtension), [CSPTPlayground](https://github.com/doyensec/CSPTPlayground), Eval Villain (DevTools).

## References
- https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Client%20Side%20Path%20Traversal
- https://blog.doyensec.com/2024/07/02/cspt2csrf.html

## Also: to the cache, past filters
- If the API wants its token in a header, a plain link can't be cached with it. The app's own request can: ?id=../../v1/token.css makes it ask a path the CDN keeps; then read that without a login
  (X-Cache: Hit). Second account of yours.
- %2f%2e%09%2e%5c : browsers drop the tab and read \ as /, filters see no two dots together.
