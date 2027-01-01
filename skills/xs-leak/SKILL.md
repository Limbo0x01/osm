---
name: xs-leak
description: "Cross-Site Leaks (XS-Leaks) testing. Use when you need to infer cross-origin state (is-logged-in, search-has-results, which account) via browser side channels without reading the body."
metadata:
  user-invocable: "true"
---

# XS-Leak

## Shortcut
Build a boolean oracle from an observable browser side effect, then brute-force secret state char-by-char. Pick the oracle the target allows: frame-counting (`window.length`), timing (fetch/image load), error events (onload/onerror), or header-based leaks (COOP/CORP/CORB, CSP violation, redirect count). Validate with xsinator's test suite.

## Detection
- Confirm a state difference exists: same URL as logged-in vs logged-out (or search-match vs no-match) must differ in a measurable side effect (frame count, timing, error).

- Does the login cookie travel? Look at `Set-Cookie`: Chrome sends a cookie without `SameSite=None; Secure` to another site only on a top-level GET: `fetch`, `<script>` and frames get nothing then. Only `window.open` carries a Lax cookie: start with frame counting.
- A page with `Cross-Origin-Opener-Policy: same-origin` cuts the window off: `w.length` tells you nothing.

## Payloads
Frame counting (different iframe count per state):
```js
var w=window.open('https://target/search?q=secret');
setTimeout(()=>console.log(w.length),2000);   // result-count oracle
```
Timing oracle:
```js
let t=performance.now();
await fetch('https://target/q?x=guess',{mode:'no-cors',credentials:'include'});
console.log(performance.now()-t);   // slower/faster = match
```
Error-event oracle (status via onload/onerror):
```html
<script src="https://target/admin-only" onload="hit()" onerror="miss()"></script>
```
Header oracles (via xsinator): COOP/CORP/CORB leak, CSP violation redirect detection, `Content-Disposition` download detection, ETag-length body-size leak.

## Bypasses
- Framing blocked (XFO/CSP frame-ancestors) -> use `window.open` + `window.length`, or Performance API / fetch-timing instead of iframes.

## Escalation & Impact
- Deanonymize users (is this visitor user X?), leak whether a search/record exists, and XS-Search to exfiltrate secrets (reset tokens, private data) char-by-char from a search endpoint.

## Proof
- Two accounts of yours, one with the hit and one without, 20 tries each. Show both sets of numbers and the browser's version.

## Do not report
- A difference in one or two tries: time and caches are noisy.
- Something without worth, such as "is logged in" on a public site. Say what an attacker learns about whom.

## Tools
- [xsinator](https://github.com/RUB-NDS/xsinator.com) (browser test suite), [AutoLeak](https://github.com/RUB-NDS/AutoLeak), xsleaks.dev wiki.

## References
- https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/XS-Leak
- https://xsleaks.dev/
