---
name: session-management
description: "Session handling testing. Use when checking login sessions: fixation, logout, password change, refresh tokens, cookie flags, guessable session ids."
metadata:
  user-invocable: "true"
  credit: "written for osm, with ideas from Claude-BugHunter by Sachin Sharma (CC BY 4.0), see LICENSES"
---

# Session management

Setup
- One account of yours, logged in twice: session 1 and session 2, each in its own cookie jar. Pick an address that shows
  who you are (/api/me) and keep its normal answer. A made-up cookie must not get that answer, or the test says nothing.
- An app may have several cookies and a token: find out which one decides, by leaving them out one by one.

Test
1. Logout: keep the cookie's value, log out, send the old value by hand (not from the jar: logout empties it).
2. Password change in session 2: does session 1 still work? The same for a reset by mail, an email change, MFA turned on,
   "log out everywhere", a role taken away, an account blocked or deleted.
3. Fixation: note the session id before the login, log in with it. Is it the same after? Then: does the server take an
   id that you made up? And how would it get to a victim (a link with ;jsessionid=, a cookie set from a subdomain)?
4. Refresh token: use it twice. The second time must fail, and best end the whole family. Does it live on after logout?
5. Ids: collect 20. Counters, times, user ids, base64 or a signed cookie with a weak key (Flask, Express, Rails)?
   Playbooks insecure-randomness, jwt.
6. Cookie: HttpOnly, Secure, SameSite, Domain (a whole .acme.com hands it to every subdomain), lifetime.
7. The session in the address: goes into logs, and to other sites in the Referer if the page's Referrer-Policy is lax.

Proof
- The old session gets the account's own data after the event that had to end it: answer before, event, answer after,
  with times. Try again after some minutes: some servers need a moment.
- Fixation: a second browser that only knew the id from before is logged in.

Do not report
- A missing HttpOnly or SameSite alone: it only makes an XSS or CSRF worse.
- A new session after logout that single sign-on gave you: send the old cookie without following redirects.
- A 200 without the account's data, such as a page's shell or a cached answer.
- A JWT that lives on for a few minutes after logout: known and accepted by many; low, and say how long.
- Several sessions at once: that is normal.

## Also: cookies from a neighbour
- A subdomain sets the same name with Domain=.site and a longer Path: it is sent first. Good for session fixation and CSRF tokens. __Host- stops it, unless the server trims names (U+2000 or U+00A0 in front) or reads $Version=1.
- Some hundreds of cookies push the oldest out, HttpOnly ones too. Own browser only.
