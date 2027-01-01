---
name: report-writing
description: "Bug bounty report writing. Use when a proven bug has to be written up for HackerOne, Bugcrowd, Intigriti or a vendor: title, steps, impact, severity, answers to a triager."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Writing the report

The reader is a triager with many reports open. They should understand the bug from the title, and see it happen within five minutes.
/report writes the proven facts; this is for the words around them.

Order
1. Title: what an attacker can do, to whom, where. "Any customer can read other customers' invoices at GET /api/invoices/{id}",
   not "IDOR in API".
2. Summary: two or three sentences. The check that is missing, and what follows from it.
3. Steps: numbered, from a fresh login, one action each, with the full request as text. Say which account is which. Somebody who
   doesn't know the app must be able to follow them. Cookies and tokens as <ALICE_COOKIE>.
4. Evidence: the part of the answer that shows it, with other people's data blacked out. A picture only beside the text.
5. Impact: what was shown, for this app. What you didn't try gets "could", and why you stopped.
6. Severity: the CVSS vector with a reason for each part that can be argued about. Does it need an account (PR:L)? Somebody's click
   (UI:R)? One record at a time or all of them?
7. Fix: one or two sentences.

Words
- Short sentences, plain facts, no "critical!!", no lecture on what XSS is, no copied definition.
- Every claim has its request in the report. Cut what the evidence doesn't show.
- One bug, one report. The same missing check on five addresses is one report with a list.

Platforms
- HackerOne: pick the asset and the weakness from their lists. Bugcrowd: the category of its rating list (VRT) sets a first priority;
  when yours is worth more, say so in the first lines, with the reason. Intigriti and YesWeHack: CVSS counts.
- The program's page wins over all of this: required headers, test accounts, what it doesn't pay for.

Answers to a triager
- "Can't reproduce": do your own steps again from a fresh login, then send what was missing. "By design": name the page of theirs
  that promises the opposite. "Duplicate": ask which came first, and leave it there. "Too low": one new fact, once.
- Stay polite and short. No deadline, no threat, and nothing public before they agree.

The user sends it, never you. Before that: playbook finding-check.
