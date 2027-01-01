---
name: compliance-mapping
description: "Compliance mapping: tie findings to PCI DSS, ISO 27001, SOC 2, NIST 800-53 or HIPAA controls. Use when an auditor or customer asks which control a finding breaks, or for the evidence and gaps before an audit."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Findings and the rules they touch

You help to prepare. Only an auditor says "compliant", and only for what they looked at. Never write that a company is or isn't.

1. Ask: which standard and version, which systems are in its scope, who reads it, by when? A finding outside that scope isn't a gap in it.
2. Group findings by cause, then map the cause, not the symptom. One main control for each standard is better than ten.
3. Write for each: finding, control number, what the control asks for in your own words, what is missing, evidence (file, request, date), fix, owner.
4. Say what you did NOT check: policies, training, contracts and physical things don't show in a test.

Cause | PCI DSS 4.0.1 | ISO 27001:2022 Annex A | SOC 2 | NIST 800-53 r5
- Missing access check, IDOR | 7.2, 6.2.4 | 8.3, 5.15 | CC6.1, CC6.3 | AC-3, AC-6
- Injection, XSS | 6.2.4 | 8.28, 8.26 | CC8.1, CC7.1 | SI-10
- Old software, known CVE | 6.3.3, 6.3.1 | 8.8 | CC7.1 | SI-2, RA-5
- Weak login, no second factor | 8.3, 8.4 | 8.5, 5.17 | CC6.1 | IA-2, IA-5
- No lockout or limit | 8.3.4 | 8.5 | CC6.1 | AC-7
- Default passwords, open services | 2.2.2, 2.2.4 | 8.9 | CC6.1, CC7.1 | CM-6, CM-7
- Keys or passwords in code | 8.6.2 | 5.17, 8.4 | CC6.1 | IA-5
- No TLS or weak TLS | 4.2.1 | 8.24, 8.20 | CC6.7 | SC-8, SC-13
- Data stored in the clear | 3.5.1 | 8.24 | CC6.1 | SC-28
- Nothing logged | 10.2 | 8.15, 8.16 | CC7.2 | AU-2, AU-12
- No separation of networks | 1.3, 1.4 | 8.22 | CC6.6 | SC-7
- Scripts of others on a pay page | 6.4.3, 11.6.1 | 8.28, 5.21 | CC8.1, CC9.2 | SI-7, SR-3
- Accounts of people who left | 8.2.5 | 5.18, 6.5 | CC6.2, CC6.3 | AC-2, PS-4
HIPAA, 45 CFR 164.312: (a) access, (b) audit, (c) integrity, (d) who is it, (e) sending. Risk analysis: 164.308(a)(1).
The PCI DSS 4.0.1, NIST 800-53 r5, HIPAA and ISO 27001:2022 numbers were checked against the published texts, SOC 2 only against summaries. Compare the ones you use with the user's own copy.

Traps
- PCI DSS: the code on a card's back may not be kept after the payment, not even encrypted (3.3.1). Tests from inside and outside once a year and
  after big changes (11.4); findings are fixed and tested again (11.4.4, fix-check). Separation is tested too (11.4.5).
- SOC 2 has no fixed list: the company writes its controls. Type I is one day, type II a period: one screenshot isn't enough there.
- ISO 27001: the "Statement of Applicability" says which controls count. A control left out needs a reason.
- A CVSS score isn't a compliance level. fix-priority for the order.

Evidence that holds: a system export with date, system and who took it; a sample chosen from a full list; the setting and a log that it works.
Weak: a policy text alone, a picture without a date. Mask personal and card data in it.

Result: a table by control with open, partly, met as far as tested, not tested. Then the three gaps that matter most and what evidence is missing.
