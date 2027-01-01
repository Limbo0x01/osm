---
name: mass-assignment
description: "Mass assignment / autobinding testing. Use when an API binds JSON/form input straight onto a model (profile/order/user update) and you can add fields like role or isAdmin."
metadata:
  user-invocable: "true"
---

# Mass Assignment

## Shortcut
On any create/update endpoint, add extra fields the UI doesn't send and see if they stick. Learn the full object shape from a GET response, then re-POST with `isAdmin`, `role`, `verified`, `balance`, `userId`, etc. Common in Rails/Django/Laravel/Spring autobinding. Start with sign-up, profile and invite; your own accounts only.

## Detection
- GET the object to learn all its fields, then add the sensitive ones to your update request.
- One field at a time: an unknown one may refuse the whole request. First a harmless one that the page doesn't let you set (created_at, verified). Errors such as "unknown property" name the fields that exist.
- Re-GET after the update: if the injected field persisted/changed state, it's mass assignment.
- False positives: the API returns your injected field in the response echo but didn't actually store it. Confirm via a fresh GET or an observable privilege change, not the echo.

## Payloads
Add privileged fields to the body:
```json
{"username":"me","email":"me@x.com","isAdmin":true}
{"...":"...","role":"admin"}        {"role":{"id":1}}      # nested
{"...":"...","verified":true,"email_verified":true}
{"...":"...","user_id":BOB_ID}                # your second account
```
If JSON is filtered, retry as form-encoded or query params; try alternate casings (`isadmin`, `is_admin`, `admin`).

## Bypasses
- Allowlist on the main endpoint -> try a different one hitting the same model (admin API, bulk import, PATCH vs PUT, mobile/GraphQL mutation).
- Field blocked at top level -> nest it (`{"user":{"role":"admin"}}`) or use array/dot notation (`user.role=admin`).

## Escalation & Impact
- Privilege escalation (`role`/`isAdmin`), payment/logic abuse (`balance`/`price`), account takeover (`email`/`user_id` reassignment), bypassing verification.
- Proof: the new right at work (one read of an admin-only address), then put the field back. Money, credit or a plan only if the program allows it, by the smallest step.
- Do not report: a field that is stored and that nothing reads; your own display settings.

## Tools
- Burp Repeater + param-miner/Arjun to discover acceptable field names; diff GET before/after.

## References
- https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Mass%20Assignment
- https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html
