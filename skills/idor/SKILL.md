IDOR: change an object id in a request to reach another user's data or actions.

Use when a request names an object: an id, uuid, filename, order or account number, in the path, query,
body, a header or a cookie.

Setup
- Two accounts you own, A and B, each logged in (separate cookies or tokens). Never touch real users' data.
- With A, find a request that names A's object; with B, note B's matching object id.

Test
1. Replay A's request with B's id, A's session. Try every place the id appears: path (/orders/123),
   query (?id=123), JSON body ({"user_id":123}), form fields, headers (X-User-Id) and cookies.
2. Try id variants: number +1/-1, the uuid from B, an email or username instead of the id, an array
   ([123,124]), a second copy of the parameter (id=A&id=B), and the old API version (/v1/ for /v2/).
3. Put B's id into A's own object (attachment_ids, label_ids, parent_id, a webhook, an export) and open A's object:
   the check is often only on the front door.
4. Reads: does A see B's object? Writes: can A change or delete B's object (PUT/PATCH/DELETE/POST)?
   In osm, prove a write with prove_change, which puts the value back. Only a harmless text field of B's
   object: never a password, email, login, role or price, and nothing that deletes.
5. Check every response: the status alone lies. A 200 with an empty body or A's own data is not a bug.

Proof
- For each finding keep the exact request and response pair: A's session, B's id, and B's data (or the
  change to B's object) in the response or in B's own view afterwards.
- Show the same request with A's own id as the baseline.
- Where could an attacker get the id? Counting up, a list, a public page, an invite. If nowhere, say so: it lowers the severity.

Do not report
- Ids that are public by design (profile pages, product ids).
- Guessable ids alone, without access to data you shouldn't see.
- A 403/404 that leaks nothing.

## Also: body against path, company fields, lists, OData
- PUT with your id in the path and the other's "id" in the JSON body. Which one is changed?
- X-Org-Id, X-Tenant-ID, tenantId, projectId: put in your second company's value, also where the app sends none.
- A list bound by a parameter (?userId=): leave it out, empty, *, %. Stop at the first foreign entry.
- Test each state of a thing: open and accepted invites, active and archived. One of them often has no check.
- OData ($filter, $orderby, $expand): odata.
