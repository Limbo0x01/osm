---
name: xssi
description: "Private data in scripts and JSONP answers that any website can include. Use when a .js address or a callback= answer changes with the login."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Data that leaks through a script tag

A page of another site can't read your JSON, but it can run your script. If that script holds the visitor's data, the page has it.

Find
1. Collect .js addresses and answers with callback=, jsonp=, cb= (recon-code, hidden-parameters: also add ?callback=x to JSON addresses).
2. Ask each twice, with and without your cookie, and compare. Only those that differ and hold private data go on.
3. Is it runnable? name({...}) , var user = {...} , or a plain array. An object alone {"a":1} is a syntax error and safe. )]}' or for(;;) in front is the protection.

Show it
Page on your own origin, opened in the browser where your second account is logged in:
<script>function x(d){document.body.append(JSON.stringify(d))}</script><script src="https://TARGET/api/me?callback=x"></script>
For var: read the global afterwards. Show a value that only that account knows.

It needs the cookie to be sent from another site: SameSite=None, or no SameSite in a browser that still allows it. With Lax or Strict it works only from a page under the same site (subdomain-takeover, xss on a neighbour). Login by header: nothing leaks.
Also blocks: Cross-Origin-Resource-Policy: same-origin, and nosniff with a JSON type.

Do not report: scripts that are the same for everybody, CSRF tokens in a script without the way to use them, a callback that only reflects.
Its other use, running code past a strict policy: csp-bypass.
Fix: JSON only, no callbacks, login data not in scripts; CORS for the partners that need it; SameSite cookies.
