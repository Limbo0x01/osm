---
name: javascript-files
description: "JavaScript file analysis. Use when a web app ships bundles and you want its hidden endpoints, routes, roles, feature flags, source maps and keys."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Reading a site's JavaScript

osm's crawl already lists addresses, risky sinks and keys from the scripts it meets. This is for what it can't decide.

Get them all
- Scripts that load later: the bundle's own table of chunk names, import(), /_next/static, asset-manifest.json, the admin or staff bundle that
  is named but never loaded for you. Ask for those too: a file is public, the API behind it shouldn't be.
- Source maps: the last line (sourceMappingURL), or FILE.js.map. With one you have the original files, comments included.
- Older versions from the web archive: addresses that left the page often still answer.

Read for
1. Addresses: fetch(, axios, baseURL, "/api/, graphql, wss://. Note the method and the fields of the body, not only the path.
2. Routes and roles: path:, isAdmin, role ===, can(, permission. What the page hides, the server has to refuse: admin-functions.
3. Flags: feature, beta, enabled, debug, internal. Turning one on in your browser shows pages and the requests they make.
4. Fields the page never sends but knows (price, status, ownerId): mass-assignment.
5. Hosts: staging, internal and partner names. Check the scope before you touch one.
6. Keys: most in a page are meant to be public (Maps, Firebase, Stripe pk_, Sentry). Worth a look: sk_, AKIA, private keys, tokens with
   a name in them. api-key-leaks says how to check one.
7. Where text from the address or from postMessage goes: innerHTML, eval, location: xss, dom-clobbering.

Then ask each new address once without a login and once as each account.

Proof: what the address gives, or what the key may do. Do not report: a source map, a public key, or a list of addresses, alone.
