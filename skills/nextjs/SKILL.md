---
name: nextjs
description: "Next.js testing. Use when a site runs on Next.js or React Server Components: /_next/ paths, __NEXT_DATA__, Next-Action, middleware, the image optimizer."
metadata:
  user-invocable: "true"
  credit: "written for osm, with ideas from Claude-BugHunter by Sachin Sharma (CC BY 4.0), see LICENSES"
---

# Next.js

Recognize it
- /_next/static/, __NEXT_DATA__ (pages router) or self.__next_f (app router), x-powered-by: Next.js, x-nextjs-cache.
- Version: in a browser console window.next.version; in the scripts under /_next/static/chunks/. The build id is in the
  page; /_next/static/BUILDID/_buildManifest.js lists the pages.

Test
1. Middleware as the only guard, CVE-2025-29927 (fixed in 12.3.5, 13.5.9, 14.2.25, 15.2.3): a page that sends you to the
   login, again with the header x-middleware-subrequest:
   middleware:middleware:middleware:middleware:middleware     or src/middleware, five times as well
   older: middleware     pages/_middleware
2. React Server Components, CVE-2025-55182 "React2Shell": code runs before any login, app router with React 19
   (fixed in Next 15.0.5, 15.1.9, 15.2.6, 15.3.6, 15.4.8, 15.5.7, 16.0.7). knowledge CVE-2025-55182 has more. On a real
   program a check that only calculates something, or the version alone as a lead.
3. Server actions: every one is a public POST. Find the ids in the scripts (createServerReference("ID")) or in a request's
   Next-Action header. Repeat a real one without a cookie, then as another account with that one's ids (idor).
   A GET page that checks the login doesn't protect its actions.
4. Data next to the page: /_next/data/BUILDID/PATH.json for each guarded page, without a login and as another account;
   in the app router the same address with the header RSC: 1. Look in __NEXT_DATA__ and the RSC text for fields that the
   page doesn't show: other users' data, tokens, internal addresses.
5. /_next/image?url=ADDRESS&w=64&q=75: fetches only what its config allows; 400 is that list at work. An allowed host with
   an open redirect, or ** as the allowed host: then ssrf, with a callback. CVE-2024-34351 (below 14.1.1): a server action
   that redirects follows your Host header.
6. /api/ routes: each checks its login by itself, or not. /api/revalidate, /api/preview, /api/draft: what secret?
7. Source maps: the script's address plus .map. Secrets named NEXT_PUBLIC_ are in the scripts, and meant to be.
curl takes /../ out of an address before it sends it: use --path-as-is for paths with dots.

Proof
- The guarded page's content, not only a 200: compare it with the login redirect and with what a user sees.

Do not report
- __nextjs_original-stack-frame giving 404: it exists only in dev mode. Public NEXT_PUBLIC_ keys. The build id.
- A version in the range where the guard isn't the middleware: try it.
