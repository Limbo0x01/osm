---
name: personal-data
description: "Personal data exposure (PII, excessive data in API answers). Use when answers, exports, caches, logs or links may hold more about people than the page shows."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Personal data that gets out

Look, and take as little as possible. Two records that belong to your own test accounts prove the same as a thousand strangers'. If real
people's data shows up: stop, keep one redacted example, don't store or search the rest, and tell the user.

Where it gets out
1. Answers with more than the page shows: compare the JSON with the screen. Profiles, comments, members, search, autocomplete, order
   tracking, "invited by". Look for email, phone, birth, address, ip, last_login, token, hash.
2. Ways to ask for more: fields=, include=, expand=, a GraphQL selection, limit=, an older API version, .json or .csv at the end.
3. Ids that lead to people: idor. Lists meant for staff: admin-functions.
4. Files: exports, invoices and uploads at an address without a login; a signed link that never ends; names that count up.
5. Caches: a private page kept for everybody (web-cache-deception). Archives and search engines that hold links with a token or an email.
6. Forms that tell: "this email is registered", a hint such as j***@acme.test, a name shown for a phone number.
7. Third parties: an email or a token in an address goes out with the Referer and to analytics.

How bad is it?
- What kind: health, identity papers, payment, position and messages weigh most; a name alone little. How many people, for whom (everybody,
  or any customer), and can it be read one after the other? Show that with the ids of your own two accounts.

Proof
- In osm: prove_access with a private value of the other test account. The request, and the field, redacted.

Do not report
- What people made public themselves, staff names on a company page, your own data in your own answer.
