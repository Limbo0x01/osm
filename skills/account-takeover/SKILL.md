---
name: account-takeover
description: "Account Takeover testing. Use when a password-reset, email-change, or login flow lets you influence where a reset token goes or whose account a request targets."
metadata:
  user-invocable: "true"
---

# Account Takeover

Two accounts of yours: alice is the attacker, bob the victim, each with a mailbox you read. All ways end in bob's account.

Test
1. Password reset: playbook password-reset. First the email twice or as a list, a changed Host (host-header), the token in the answer.
2. Email change, as alice and then in bob's session: without the password or a code? Does the old address get a warning, and does the
   new one work before it is confirmed? Then a reset goes to it, and a stolen session becomes the account.
   Alice's request with bob's id or email in it: idor. From another site: cross-site-request-forgery.
3. Before the victim signs up: register bob's address with a password and don't confirm it. Then sign bob up with Google or SSO. Does the
   first password, or the session from before, still open the account?
4. Login by link or code: does asking for it already give a session? Is the code in the answer, does it work for another address, or twice?
5. SSO: does the app join accounts by an email that nobody verified (oauth, saml-injection)?
6. Names that fall together: "bob ", BOB, a dot, wide or ringed letters (demⓞ@ becomes demo@ with NFKC). Only for names you own: register
   the variant of bob's, then log in or reset. Example: CTFd CVE-2020-7245, "admin " with a space.
7. Invites and phone numbers: can alice accept bob's invite, or move bob's number to herself?
8. Steal the session: xss, a cookie for all subdomains with subdomain-takeover, cors-misconfiguration, web-cache-deception.
9. Guess it: session-management, insecure-randomness, brute-force-rate-limit, mfa-bypass.

Payloads for the email field
```
email=bob@a.test&email=alice@a.test          {"email":["bob@a.test","alice@a.test"]}
email=bob@a.test,alice@a.test                email=bob@a.test%0d%0acc:alice@a.test
POST /api/changepass {"email":"bob@a.test","password":"..."}         PUT /api/user/BOB_ID {"email":"alice2@a.test"}
```

Proof
- You are in bob's account with what alice has: show something only bob sees (/api/me), and the steps without the flaw refused beside it.
- A 200 or "mail sent" proves nothing: whose mailbox got what?

Do not report
- What needs bob's password, his open session or his phone: say so, and don't call it a full takeover.
- A changed request after which the mail still goes to the first address only.
- The token in the address of the reset page, alone. Browsers send other sites only the origin in the Referer, unless the page sets
  Referrer-Policy: unsafe-url or no-referrer-when-downgrade.

## References
- https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Account%20Takeover
- [unisub](https://github.com/tomnomnom/hacks/tree/master/unisub), [Unicode pentester cheatsheet](https://gosecure.github.io/unicode-pentester-cheatsheet/)

## Also: mail parsers, public scans, freed names
- Sign-up limited to one mail domain: encoded words in the address (=?x?q?me=40yours.test=3e=00?=x@allowed.test) may be read one way by the check and another way by the mailer.
  Use your own box.
- Mail filters send links to urlscan.io as public scans: search it for the target's domain. Reset links and tokens lie there. Don't open other people's.
- Delete or rename your account A, take its name, slug or mail with B: does B get A's files, memberships or links?
