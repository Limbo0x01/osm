---
tags: [project, offsec, ai, plan, web, bugbounty]
date: 2026-12-19
---
# Agent Build — Bug Bounty / Web Phase (buildable spec)
> Current design and milestones: `docs/superpowers/specs/2026-12-22-bounty-design.md` (it wins where the two differ).

Phase 2 of the OSM cyber agent. Overview: [[Agent Build Plan]]. Lessons: [[AI Pentest Agents Landscape]]. **Do not start until [[Agent Build — CTF Phase]] meets its exit criterion** (proven engine: evidence gate, blackboard, scope, audit, CI eval-delta).

> **For the agent picking this up:** Phase 1 proved the *engine* on CTF. This phase adds the *web capability* on top of that proven engine. Reuse the engine primitives (blackboard, scope, evidence gate, audit, supervisor) as-is — do not re-invent them. Minimal code, correctness never cut. Inspect the repo and the CTF engine before building.

## Goal (done when)
The agent finds and **validates** real web vulns in authorized scope with a **low false-positive rate**, measured on a web eval set (not just CTF). Every finding has a reproducible PoC and request/response evidence. No finding without proof.

## Why this is harder than CTF (design against it)
CTF = one flag, guaranteed solvable, self-contained. Bounty = open-ended, no guaranteed bug, huge scope, business logic, authenticated multi-step flows, and **false positives cost real trust**. CTF proved the engine; it did NOT exercise any of the web surface below.

## Language: Go (engine already Go from Phase 1)
The engine is already Go. This phase is where its concurrency finally pays: add **worker pools for parallel recon/fuzzing/multi-endpoint testing** and a scheduler. Benchmark before/after so the concurrency is justified, not assumed.

## What to add
1. **Coverage engine.** `endpoint × parameter × vuln-class` matrix; the *engine* picks the next untested cell and loads the matching playbook. Fed by recon. Fixes cascading misses + over-long LLM planning.
2. **Playbooks** = the installed skills (xss, sqli, idor, ssrf, ssti, jwt, graphql, auth, business-logic, …). Token-minimal, one per bug class, loaded on demand. Community contribution surface.
3. **Browser + proxy.** Playwright/CDP for DOM, screenshots, sessions, logged-in flows, multi-step journeys. A recording MITM proxy captures all HTTP as evidence. GUI + business-logic flaws must be first-class.
4. **Auth handling.** Credentials, login, TOTP/email, session reuse across steps; test authn/authz boundaries.
5. **Business-logic module.** Price/qty/refund tampering, workflow bypass, auth-boundary tests — its own playbooks + reasoning, not scanner cells. (This is where humans still beat agents — ARTEMIS 13 vs 9.)
6. **Collateral-damage guards.** Per-target request budgets; detect account lockout / service disruption (429/423/auth-fail spikes); "destructive" tool class always asks. Scope check applies to agent-generated scripts too.
7. **Reporting:** Markdown + JSON + **SARIF 2.1** (severity per finding, not inherited); request/response evidence + repro + CVSS + remediation. CI mode must NOT exit success on rate-limit/abort.
8. **Reviewer model** (frontier) validates each finding against evidence before it enters the report; disagreement with executor → re-test or reject.

## Tools to add (behind the Phase-1 tool interface)
`ffuf/feroxbuster`, `httpx`, `nuclei`, `nmap`, `sqlmap`, browser, recording proxy, MCP client. Each: scope-checked, sandboxed, output **parsed into the blackboard** (not pasted raw).

## Evals (build before implementation)
Private web targets + XBOW-style challenges + authenticated flows + business-logic tasks. Track: validated-vuln rate, **false-positive rate**, reproduction-success, time-to-discovery, tool-call efficiency, cost per finding. Watch benchmark contamination; keep a private held-out set.

## Safety
Authorized scope only (bug-bounty program scope or lab). Scope enforced in code against every destination incl. generated scripts. No client data / creds / private targets into public repo or (unmasked) frontier API calls.

## Working rules
Same as [[Agent Build — CTF Phase]]: smallest change that works, token-minimal in-context, evidence-driven, label proposed/implemented/tested/verified, revalidate prior plans against the repo.

## Related
- [[Agent Build Plan]] · [[Agent Build — CTF Phase]] · [[AI Pentest Agents Landscape]] · [[OSM]] · [[RAG]] · [[Business Logic Errors]] · [[IDOR]] · [[Prompt Injection]]
