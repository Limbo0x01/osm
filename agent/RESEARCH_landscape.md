---
tags: [project, research, offsec, ai]
date: 2026-12-18
---
# AI Pentest Agents Landscape (Dec 2026)
Survey of open-source pentest / red-team / bug-hunting agents, their weaknesses, and what [[OSM]]'s agent (`scripts/qwen_agent.py`) should take or avoid. Sources: READMEs + issue lists, plus appsecsanta, stingrai, strobes and zerohunt comparisons. Star counts and benchmark numbers are mostly self-reported.

## The agents
| Agent | Shape | Strong point | Main weaknesses |
|---|---|---|---|
| PentesterFlow/agent | TS/Bun TUI, md playbooks, child agents, coverage tuples, findings → md/SARIF | Coverage tracking (endpoint×param×vuln-class), `confirm_finding`, Burp bridge, local models | No sandbox (host shell, regex blocklist); scope covers HTTP only, not shell; compaction loses execution state (#6); "only report reproduced" is a prompt rule; learned memory injected across projects |
| PentestGPT | v1: drives Claude Code/Codex in stages; legacy: 3 LLM sessions over a Pentest Task Tree | Task tree idea (USENIX'24); 86.5% XBOW (historical) | Brittle supervisor/executor handoff (one bad id aborts run #582, hidden 2000-char limit #575, deadlock #568); install broken; telemetry on by default; locked to 2 vendor CLIs |
| PentestAgent (GH05TCREW) | Python, assist/agent/crew modes, notes → "shadow graph", MCP client+server | Loot notes (creds/vulns) turned into a graph | SSE server on 0.0.0.0 with no auth; host execution by default; no approval gate; unbounded self-spawning |
| Strix | Python, "graph of agents", Kali Docker, Caido proxy, browser, Python runtime | Proxy + browser + PoC focus; CI mode | Context overflow on vLLM ends scan (#2008); sub-agent messages dropped (#2010); rate limit exits 0 (#1990); scope check fooled by lookalike/decimal IP (#1921); validation is a Cloud feature |
| PentAGI | Go + React + Postgres/pgvector + Neo4j, ~15 agent roles, per-flow Docker | Adviser on repeats, reflector after 3 fails, tool caps (best small-model scaffolding) | Primary agent fabricates subtask results (#457); truncated tool args executed → scanned a public IP (#498); local tool calls emitted as text (#477); callback ports on 0.0.0.0; no automated validation; heavy stack |
| Shannon | TS, white-box: code analysis → exploit queue → exploit → validate → report | "No exploit, no report"; SARIF; 96% XBOW (white-box, hint-free) | Needs source; 5 vuln classes in OSS; no business logic; exploit stage silently drops findings (#529); no egress allowlist (#465); slow (1–1.5 h) |
| ARTEX | Go binary + Next.js UI, planner + N workers, asset graph + exploration graph | Two graphs (assets shared, exploration per task with proves/derived-from edges); recording MITM proxy | Repo withdrawn Oct 2026, 1000+ forks (some may be malicious); guardrails not enforced; noisy; used in real intrusions (FBI, Unit 42) |
| CAI | Python on openai-agents | Many CTF wins | Archived Aug 2026, unfixed prompt-injection issues, mixed license |
| HexStrike AI | MCP server exposing 150+ tools | Tool breadth | Not really an agent; unauthenticated `/api/command`; no sandbox, no validation; unsourced numbers |
| Others worth reading | Cairn (fact/intent graph), VulnBot (task graph), CHECKMATE (PDDL planner, +20% over Claude Code), ARTEMIS (beat 9/10 OSCP humans), xOffense (fine-tuned Qwen3-32B, 79% AutoPenBench), HackSynth, ARACNE | | |

## Failure modes everyone shares
1. **Fabrication**: invented tool output ("soliloquizing") and findings with no proof (PentAGI #457).
2. **Context loss**: one big nmap/ffuf output pushes earlier findings out; compaction drops state.
3. **Looping**: same command repeated; retries can lock accounts or crash services.
4. **No hard scope**: scope lives in the prompt or covers HTTP only; lookalike hosts pass.
5. **Unsafe defaults**: host execution, unauthenticated control ports, 0.0.0.0 binds, truncated args executed.
6. **Lab-to-real gap**: 87% on one-days with the advisory, 7% without; CVE-Bench ~10–13%; XBOW 104 is saturated/contaminated.
7. **Weak on business logic, chains of 5+ steps, GUI flows, auth'd APIs**.
8. **Small/local models**: tool calls as plain text, context overflow not handled, need 2–3x tokens and supervisor layers.
9. **Cascading misses**: if recon misses a service, nothing downstream tests it.
10. **Silent failures**: rate limits, empty queues and stopped scans report success.

## What OSM already has (vs. them)
- Flag/claim verifier (rejects a flag no tool output contains): stronger than most; PentAGI and PentesterFlow don't enforce this.
- Repeat guard + LoopGuard, read-only auto-approve, bubblewrap jail for CTF, step cap.
- Offline RAG (`search_kb`, `lookup_cve`, NVD): nobody else ships a grounded local KB this size.
- Real measured eval (`ctf_eval.py`, held-out kinds) and trained-in tool format, which avoids PentAGI #477.

## Improvements for OSM (priority order)
1. **Findings ledger with an evidence gate** (generalize the flag verifier): `report_finding(title, request, evidence)`. Accept only if the evidence string appears in a real tool output; else push back. Save `findings/*.md` + SARIF.
2. **Structured state outside the context**: `state.json` with hosts/ports/endpoints/params/creds/findings/tried-commands, re-injected as a short summary each turn. This replaces `fit()` dropping old messages (the 1.7B context is the bottleneck).
3. **Hard scope in code**: resolve every host in shell/HTTP args (also IP forms like decimal/hex, redirects) against an allowlist before running. Reject truncated or empty args.
4. **Coverage matrix + next-step planner in code**: endpoint × param × vuln class; the harness picks the next untested cell and the matching playbook (port PayloadsAllTheThings skills you already have), so the small model executes small steps instead of planning a whole engagement.
5. **Output summarizers**: parse nmap/ffuf/nuclei/httpx output into the state file instead of feeding raw text.
6. **Adviser on repeats** (PentAGI idea): after N failures, inject a hint from `search_kb` or switch technique.
7. **Docker sandbox for non-CTF mode** with egress allowlist, rate limit and a kill switch; audit log of every command.
8. **Eval on real-ish targets**: add XBOW-style web challenges, AutoPenBench, auth'd flows and business-logic tasks; track false-positive rate, not only solves.
9. **Bigger model for planning**: keep 1.7B as executor, use the Qwen4-35B-A3B (fine-tune playbook) as planner/reviewer.

## Related
- [[Agent Sandbox]] · [[Function Calling]] · [[RAG]] · [[Expert Iteration]] · [[MCP]] · [[Prompt Injection]]
