---
name: fix-priority
description: "Order a list of vulnerabilities by what to patch first: CVSS, EPSS, KEV, SSVC. Use when a scanner gave too many CVEs, someone asks which to fix first or by what date, or a score has to be explained."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# What to fix first

CVSS says how bad it would be. EPSS says how likely attacks on it are somewhere in the next 30 days. KEV is CISA's list of CVEs that were
really attacked. None of them knows this network. Sorting by CVSS alone is wrong: most of KEV is below 9.0, and few of the CVEs with 9 or more are in it.

Steps
1. One row per fix, not per scanner line. The same CVE on 40 hosts is one row; 12 CVEs that one update closes are one row.
2. Is it there? Package, real version, switched on, reachable. A distribution fixes bugs without a new version number. Not confirmed:
   own list "to confirm", never mixed in.
3. Look each CVE up with the knowledge tool: score, vector, EPSS, KEV date, public exploits. Write down the date of the data. Don't fill
   a gap from memory. No score at NVD doesn't mean low: since April 2026 NVD scores only some CVEs.
4. Answer four questions per row:
   exposed: can a stranger reach it from the internet? Say how you know. Unknown counts as yes.
   in KEV? For your own finding, which has no CVE: did you prove it?
   automatable: can a script do every step, for many targets?
   impact: total = full control of the software; partial = some data, some control, or a crash.
   CISA's answers to the last two are in the CVE's record. The user can run:
   curl -s https://cveawg.mitre.org/api/cve/CVE-ID | jq -c '.containers.adp[]?.metrics[]?.other | select(.type=="ssvc") | .content.options'
   Empty answer: take not automatable and total, and say it is assumed.
5. Read the deadline, in calendar days (CISA's directive BOD 26-04, table 1; a duty for US agencies, a good rule for others):
   exposed, KEV:       automatable total 3 + look for a break-in, partial 3 | not automatable total 3 + look for a break-in, partial 14
   exposed, not KEV:   automatable total 3, partial 14                      | not automatable total 14, partial 60
   internal, KEV:      automatable total 3 + look for a break-in, partial 14 | not automatable 14
   internal, not KEV:  automatable 60                                       | not automatable: with the next upgrade
   It replaced BOD 22-01 in June 2026.
6. Same deadline? Higher EPSS first, then the machine with more to lose, then the cheaper fix.
7. Two small bugs that together give admin count as what they give (exploit-chaining).
8. No patch, or not in time: take it off the internet, switch the part off, or block the path. Then test that, and give it an end date.
"Look for a break-in" means patching is not enough: somebody was perhaps there before. Playbook incident-response.

Reading the numbers
- EPSS 0.1 is already in the top 5 percent of all CVEs. It is no proof of an exploit, and it knows nothing of your own findings.
  A low EPSS never overrules KEV.
- CVSS 3.1 vectors that come up often:
  9.8 AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H  code without login      7.5 AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N  all data without login
  6.5 AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N  a user reads others'    6.1 AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N  reflected XSS
- SSVC is a decision, not a number: Track, Track*, Attend, Act. CISA's tree asks: attacked, automatable, impact, importance for the
  mission. Act = attacked, and the mission is high with automatable or total, or medium with both. It gives no days.
- CVSS 4.0 has no S; it adds AT and splits the impact in VC/VI/VA and SC/SI/SA. Its number comes from a table: write the vector, the user
  takes the number from FIRST's calculator. Don't guess it, and don't compare it with a 3.1 number.

Result
- A table: nr, what to do, where, why now (the four answers), by when, who. Then "to confirm". Then "later, and what would change that".
- No home-made formula with weights. Each place in the order has one sentence that the owner can argue with.
- How sure: say which answers you checked and which you assumed.

## Also: was the scan logged in?
- Nessus: 19506 (says if it had a login), 21745 (login failed), 110385 (too few rights), 117887 (local checks ran). A host scanned without a login is "not checked", not clean.
