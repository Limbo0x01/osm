---
name: fix-check
description: "Retest a bug after the fix: is it really closed, or only the one payload? Use when a developer or program says fixed, a patch or pull request should be verified, or a regression test is wanted."
metadata:
  user-invocable: "true"
  credit: "written for osm, with ideas from pentest-ai-agents (MIT), see LICENSES"
---

# Does the fix hold?

One question: is the cause gone, in the version that runs, and does the thing still work? "Merged", "deployed" and an empty scan are no answer.

Steps
1. Take the old proof as it was: same request, same kind of account. No old proof: say so. Then it is a new test, not a retest.
2. Does the new version run? Version, build number, a changed script name. Behind a load balancer send it ten times: one old server is enough.
3. Control: the normal action works with this session. An expired login or a firewall's block page looks just like a fix.
4. Send the old proof. It works: NOT FIXED, stop. It fails: note how. 403 or 404 from the app is good. A 500 is no fix yet. A block page
   of a WAF means the bug is still behind it.
5. The same bug in another form: five to ten tries from the table, not a new scan.
6. The same bug in another place: other methods, old API version, mobile API, GraphQL, export, batch, websocket, other id fields.
   With source: git show FIX_COMMIT, then rg -n 'OLD_FUNCTION\(' for callers the patch forgot.
7. Normal use: O'Brien, a+b@example.test, a big file, the owner's own object, an admin.
8. Leftovers: are old tokens, sessions and leaked keys refused now? Is text that was stored earlier still dangerous?

Half fixes and what to try
- IDOR: only GET checked, or the id made hard to guess. PUT, DELETE, export, a list with a filter, the id in the body, the known id.
- Admin function: only the button hidden, or the path blocked. Direct call, /Admin, /admin/, //admin, another method.
- XSS: <script> filtered. An attribute, a URL, inside a script, and every other page that shows the value.
- SQL injection: quotes escaped. Number fields, sort columns, other parameters of the query, a stored value used later.
- SSRF: names forbidden. 127.1, [::1], [::ffff:127.0.0.1], a redirect from an allowed host, a name that points inside.
- Path: ../ removed once. ....//, %2e%2e%2f, encoded twice, an absolute path, a backslash.
- Command: ; and | blocked. A new line, $(id), a value that starts with -.
- Redirect: "starts with" or "contains". //evil.test, https://good.test.evil.test, https://good.test@evil.test
- Race: the same parallel proof, five rounds. The safe fix is a lock or a unique key in the database.
- Reset link or token: used twice, used for another account, used after the password changed.
- Known CVE: the lock file, the built image AND the running process. Was it restarted?
The playbook of each bug has more.

Regression test
- It tests the rule, through the real route: "bob gets 404 for alice's invoice, and her name is not in the answer". Not the payload.
- A second test: alice still gets it. Without that, "always 404" passes.
- It must fail on the old code, because of its check and not because of an import. Without touching the user's files:
  mkdir /tmp/old && git archive OLD_COMMIT | tar -x -C /tmp/old ; copy the test file there and run it
  Then run it on the new code, with the rest of the tests.

Verdict, in the first line
- FIXED: old proof fails, other forms fail, other places checked, normal use works.
- PARTLY: which form or place still works, with the request. NOT FIXED. BROKE SOMETHING: what.
- CAN'T TELL: not deployed, no account, a WAF in the way, or the old proof is missing.
Then version and time, a table "sent, before, now", and what you didn't try.

Only what the first test was allowed to do, with your own accounts; remove your test data. A program's bypass: read its rules on whether it
is a new report or an answer in the old one. The user sends it.
