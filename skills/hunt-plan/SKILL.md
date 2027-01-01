---
name: hunt-plan
description: "Plan a bug bounty hunt. Use when starting on a new target, choosing what to test first, or when stuck and nothing has turned up."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Planning a hunt

Start (an hour, not a day)
1. The rules: scope, what is forbidden, rate limit, header, test accounts. Write what matters into /rules.
2. Use the app as a customer, twice: two accounts, every main action once. Note what it protects: money, private data, other
   people's rights. Bugs there count; elsewhere they hardly do.
3. Draw the borders: user and user, member and owner, tenant and tenant, free and paid, outside and inside. Each border is a question
   to the server: who checks it, and where?

Choose
- New, rarely used and odd parts first: import and export, invites, support tools, mobile API, old API versions, webhooks, billing
  changes, what was released last month. The login page of a big company has been tried by everybody.
- Per part, one kind of bug at a time, the likeliest first:
  ids in requests: idor · roles: admin-functions · prices, coupons, limits: business-logic-errors, race-condition
  an address as input: ssrf · a file: file-upload · a link in a mail: password-reset · several login ways: oauth, saml-injection
  an assistant: ai-agents · a template or export: ssti, csv-injection
- Ask what the developer took for granted: this step always comes after that one; this id only comes from our page; this field is
  never sent. Then do the other thing.

Stuck?
- Look at what you haven't touched: methods, roles, parameters, states (expired, deleted, half finished). osm's list of untested
  addresses is the start.
- Something small and strange that you passed over is a better lead than a new scanner.
- After about two hours without a lead on one part, take another part; after two days, another target. Write down where you stopped.

Notes: for each part what was tested, as whom, and the result, also "nothing". That saves the next hunt.
