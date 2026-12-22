# Proving changes to another user's data: design

Date: 2026-12-22. Milestone 2 of `2026-12-22-bounty-design.md`. Built 2026-12-22 with the recommended answers
below: `agent/internal/tools/change.go`.

## Goal
Prove that attacker can change owner's data, with no false reports, and leave the target as it was.

## The proof
One tool, offered only when two accounts exist:
`prove_change {owner, attacker, read_url, method, url, body, field}`. `body` is what the attacker sends, with `{{osm}}`
where the new value goes; `field` is where that value shows in the owner's answer (`profile.nickname`).

| Step | Who | What | Stop when |
|---|---|---|---|
| 1 | owner | GET `read_url` | no declared private value in it (not clearly the owner's), or `field` isn't text |
| 2 | attacker | the write, with a random value osm makes (`osm-4f9c…`) | the request fails |
| 3 | owner | GET `read_url` again | |
| 4 | owner | the same write with the old value | |
| 5 | owner | GET `read_url` again | |

**Proven** only if `field` held the old value in step 1 and exactly osm's value in step 3. The model can't fake it: it
doesn't know the value before the request is sent. A comment the attacker may post on the owner's page doesn't count: it adds
something, it doesn't replace the owner's field.

**Restore.** If step 5 doesn't show the old value, osm says so first, in red, with the URL, the old value and the new one.
It is also in the report and the audit log. It tries once and does not guess other ways.

## What it never does
- DELETE, or anything it can't undo.
- Fields that lock someone out or move money: email, phone, password, role, status, price, amount, quantity, balance.
  Matched by name in `field` and in the body, so it fails closed on `emailNote`.
- Objects of anyone but the two test accounts: step 1 is the check.
- More than one write per call, or a second try with other data by itself.

## Asking
Every call asks first, in every mode, `/mode yolo` too: the question shows the request, the field and how it is undone.
Nobody is there to ask in a one-shot run, so there it is refused unless the run has `-allow-changes`. Plan mode and
read-only agents never run it.

## Measured before it ships
`ctf/bounty_eval.py` gets apps with a writable IDOR, and decoys: a write that answers 200 and changes nothing, one that changes
the attacker's own object, a comment on the owner's page, a field both may edit by design. Needed: 0 false reports, every
object restored. Then VAmPI and an app osm hasn't seen.

## Limits
- JSON answers and text fields only. HTML pages come later, if hunts need them.
- Data two accounts share by design (a team's document) looks like a bug if a private value is in it. The user decides that.
- Someone else's change between steps 1 and 4 would be overwritten. With test accounts nobody else writes there.
- A write can have effects osm can't see or undo: an email sent, a log line, a webhook.

## Changed while building
- The body's changed field must be the watched one: otherwise a write to `note` while watching `mail` goes unseen.
- The body's other fields must hold what the owner has there now, or putting the old value back would not undo the write.
- In a list, only the entry around the field says whose it is, before and after: a new comment on top is not a change.
- Step 4 is skipped when nothing changed. A write that changed the attacker's own object is said, not undone.
- After the write is sent, Esc and the kill switch no longer stop the check and the restore.
- VAmPI has no harmless field to write (only email and password), so the real app was Juice Shop's product reviews.

## Decided
1. Ask in `yolo` mode too? Recommended: yes.
2. `-allow-changes` for one-shot runs, or never there? Recommended: the flag, off by default.
3. No DELETE at all? Recommended: yes, report it as a lead for the user to check by hand.
