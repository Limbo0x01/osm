---
tags: [project, offsec, ai, plan]
date: 2026-12-18
---
# OSM Agent — Build Plan
Building a from-scratch cyber agent (web + bug bounty + CTF + red team + pentest + blue team/detection). Goal: the best, and fast. Design answers the shared failure modes found in [[AI Pentest Agents Landscape]].

> **Per-phase build specs (launch a fresh agent at one of these):** [[Agent Build — CTF Phase]] · [[Agent Build — Bug Bounty Phase]]. This note is the overview; each phase file is the buildable backlog.

## Decisions
- **Language — decided 2026-12-19 (Go from day 0):** the **engine is Go from the start** (orchestrator, loop, tool-runner, scope, blackboard, evidence gate, audit, supervisor). **Rewrite** the existing Python `../scripts/qwen_agent.py` CTF agent in Go — one codebase, one static binary, concurrency ready for Phase 2+. **Not C.** **Python kept only as services behind HTTP:** model (llama.cpp OpenAI endpoint — already a server), RAG (`../osm/rag.py` as a small local server), the eval/sandbox oracle (`../ctf/`), and training. The Go agent calls these; it does not embed them. Trade accepted: we throw away the working Python agent loop and Phase 1 is slower, to avoid a Python→Go rewrite later.
- **Speed truth:** orchestrator loop is microseconds; time goes to LLM inference + tool wall-time. Speed = concurrency (parallel probes/sub-agents), model throughput, and not re-doing work. Go gives all three.
- **Models: hybrid.** Frontier API (Claude/GPT) as planner + finding reviewer; OSM 1.7B / Qwen local as the fast executor and for bulk/no-refusal steps. A model gateway abstracts both; any step can pick its model.
- **Correctness first:** the five primitives below ship before throughput tuning, but the engine is concurrent from day one so nothing has to be rewritten.

## The correctness primitives (what makes it "best", not just another agent)
These directly fix the failures every surveyed agent has.

1. **Evidence gate — "no proof, no finding".** (Shannon + OSM flag verifier, generalized.) A finding is accepted only if its `evidence` substring is present in a real, logged tool output for an in-scope target. The reviewer model re-checks reproduction. Kills fabrication (PentAGI #457) and false positives.
2. **State store outside the context — the blackboard.** A structured store, not the chat log, is the source of truth. Two graphs (ARTEX idea):
   - **Asset graph** (shared across tasks): domains, subdomains, IPs, ports, services, endpoints, params, creds.
   - **Exploration graph** (per task): goals → intents → facts → findings, edges `spawns / derived-from / yields / proves`.
   Each turn the engine injects a short rendered summary of the relevant slice, not raw history. This is the fix for the 1.7B context bottleneck (today `fit()` just drops old messages).
3. **Scope engine in code.** Every host in every shell/HTTP arg is resolved (incl. decimal/hex/octal IP forms, redirects, DNS) and checked against the allowlist *before* execution. Reject truncated/empty args (PentAGI #498). Fixes Strix #1921.
4. **Coverage matrix drives the work.** `endpoint × param × vuln-class` tuples (PentesterFlow). The *engine* (not the model) picks the next untested cell and loads the matching playbook; the small model only executes a small step. Fixes cascading misses and over-long planning.
5. **Sandbox + egress allowlist + kill switch + audit log.** Every command runs in a per-task container (Docker; bubblewrap for CTF), outbound traffic limited to scope, a global stop, and an append-only log of every command + output hash. Fixes host-execution and 0.0.0.0 defaults everywhere.

## Supervisor (small-model scaffolding — PentAGI's best idea)
- **Adviser** fires when a tool call repeats N times or a step budget hits: injects a `search_kb` hint or forces a different technique.
- **Reflector** after K consecutive tool failures: summarize what failed, re-plan.
- **Hard caps** on tool calls per task / per sub-agent, and a token/$ budget per engagement.
- **Loop + repeat guards** (OSM already has LoopGuard/near-dup).

## Planner / executor split
- **Planner** (frontier, or Qwen4-35B local): turns the objective into a task tree (PentestGPT PTT) / typed intents (ARTEX). Optionally a **classical planner** layer later (CHECKMATE: PDDL beat LLM-native planning by >20%, cheaper+faster) — big lever for "best".
- **Executor** (OSM 1.7B): carries out one intent with tools; trained-in tool-call format avoids local-model breakage (PentAGI #477).
- **Reviewer** (frontier): validates each finding against evidence before it enters the report.
- Sub-agents run **concurrently** (goroutines) and share the blackboard; messaging through the store, not direct (avoids Strix #2010 dropped messages).

## Tools (Go tool-runner, uniform interface)
`shell`, `http`, `nmap`, `ffuf/feroxbuster`, `nuclei`, `httpx`, `sqlmap`, browser (Playwright/CDP), `search_kb` (OSM RAG), `lookup_cve` (NVD), `report_finding`. Each tool: declared schema, scope-checked, sandboxed, output **parsed into the blackboard** (not pasted raw). Recording MITM proxy (ARTEX/Strix/Caido) captures all HTTP as evidence. MCP client so external tools plug in.

## Reporting
Findings → Markdown + **SARIF 2.1** + JSON, each with request/response evidence, repro steps, CVSS, remediation. CI mode exits non-zero on findings (don't repeat Strix #1990: a rate-limited/aborted run must NOT exit success).

## Phases (ship measurable value early)
- **Phase 0 — Engine skeleton (Go):** model gateway, tool-runner, sandbox, scope engine, blackboard, audit log, config. One end-to-end loop: planner → executor → tool → state → review.
- **Phase 1 — CTF domain:** reuse OSM's sandbox + eval harness (`ctf/`). Fastest path to a working, *measured* agent and a regression gate. Port the evidence gate here first (generalize flag verifier).
  - **CTF-first stabilizes the ENGINE, not web capability.** It exercises orchestrator/tool-runner/sandbox/scope/blackboard/evidence-gate/supervisor/eval. It does NOT exercise coverage matrix, browser, proxy, auth'd flows, business logic — those are Phase 2. Rule: keep the core domain-agnostic; don't bake flag-shaped assumptions into the engine, or Phase 2 fights them.
  - **Rewrite the agent in Go, reuse the oracle + services:** port the loop/tools/verifier/scope/sandbox-control of `../scripts/qwen_agent.py` to Go. Keep as-is behind HTTP/subprocess: model endpoint, RAG (`../osm/rag.py`), and the scoring oracle `../ctf/env.py` + `../ctf/ctf_eval.py` (the Go agent is the thing under test). Mine `qwen_agent.py` for logic (flag verifier, LoopGuard, jail cmд, `fit`) — reimplement, don't call.
  - **Exit criterion (don't start Phase 2 until):** Go engine drives the existing CTF harness at ≥ current Python solve rate; every reported solve passes the evidence gate; scope + audit enforced in code; PR eval-delta runs in CI. Safest crowd on-ramp too — challenges/solve-traces carry zero authorization risk.
- **Phase 2 — Web + bug bounty:** proxy + browser + coverage matrix + the PayloadsAllTheThings/OWASP skills already installed as playbooks. Evals: XBOW-style web set + auth'd flows + business-logic tasks. Track **false-positive rate**, not just solves.
- **Phase 3 — Network / internal pentest:** recon→service→exploit graph, credential handling, lateral movement, AD. Heaviest tooling + safety.
- **Phase 4 — Red team:** authorized-only; evasion/persistence modules gated behind explicit engagement config, every action logged, cleanup tracked.
- **Phase 5 — Blue team / detection (your edit):** turn the engine's audit log + attack-path graph into detections — Sigma/ATT&CK mapping, threat-hunt queries, "what would catch this" for each finding. The offensive graph is the input; defensive output is the differentiator. Spec later in its own file when Phase 2–3 land.
- **Cross-cutting from day one:** eval suite + false-positive metric + cost/latency dashboard; concurrency benchmarked each phase.

## Speed workplan (baked in, tuned later)
- Concurrent sub-agents and parallel tool fan-out (worker pool).
- Model gateway: batching, KV-cache reuse, a fast small executor, streaming.
- Tool output + RAG result caching keyed by (target, command).
- Benchmark harness per phase (wall-clock per engagement, tokens, $). Optimize only what it shows slow.

## Open questions / risks
- Frontier providers interrupt security workloads mid-scan (Shannon/Stingrai note) → OSM local fallback for gated steps.
- Benchmark contamination (XBOW 104 saturated) → build private held-out targets.
- Red-team modules are the sharp edge → authorization config + audit are non-optional, not features.

## Lessons from the other agents — the rest (added 2026-12-18)
The 5 primitives covered the headline failures; these are the specific lessons that were missing.

**Trust & hallucination**
- **Model may never assert tool output.** "Soliloquizing" (EnIGMA, ICML'25): the agent imagines a command's result and builds on it. Rule: every observation must come from the tool-runner with an output id; the executor can only cite ids, never invent output. (Distinct from the finding evidence-gate.)
- **Target content is untrusted input → prompt-injection defense.** The agent reads attacker-controlled pages, banners, repos, HTTP responses. Tool output is fenced as *data*, never instructions; a classifier flags injection attempts; secrets/keys in output are not acted on as commands. Most surveyed agents have zero defense here — a real differentiator.
- **Dual-model check.** Reviewer (frontier) disagreeing with executor on a finding = auto-reject or re-test. Cheap hallucination cut.
- **Validation must not silently drop.** Shannon #529: rejected hypotheses are *logged* (with why), never vanished — else false negatives. The gate records accept+reject.

**Safety & collateral**
- **Destructive-action awareness, not just rate limits.** Retries lock accounts / crash services (brute force, OTP, fuzzing). Per-target request budgets, lockout detection (watch for 429/423/auth-fail spikes), and a "destructive" tool class that always asks.
- **Scope applies to generated code too.** An agent-written script must be scope-checked before it runs, not just direct tool calls (scope drift).
- **Human-in-the-loop tiers:** `ask` / `auto-safe` (read-only auto) / `yolo`, per-engagement, plus allow-once. Kill switch is the floor, not the only control.

**Privacy (matches OSM ethos)**
- **No telemetry by default** (PentestGPT ships it on — don't).
- **Redact secrets/PII before logs, snapshots, and before any frontier API call** (PentAGI #467, PentesterFlow). Target/client data stays local; frontier sees masked prompts. OSM-local fallback for steps that can't be masked.

**Robustness / ops**
- **Resumable engagements:** blackboard + audit log already make state durable → snapshot + `--resume` with a recap (PentesterFlow/Shannon workspaces).
- **Correct failure signaling:** rate-limited / aborted / context-overflow must NOT exit success (Strix #1990, #2008); handle context overflow by compaction, not death.
- **SARIF done right:** severity per finding, not inherited from the first of its CWE (Strix #2004).
- **Container reuse** across steps of a run (startup cost; Strix #1978), with a clean teardown.
- **Local-model tool-calls:** trained-in format + a repair step for models that emit calls as text (PentAGI #477).

**Capability gaps where humans still win (ARTEMIS: human 13 vs agent 9)**
- **Business-logic module:** price/qty/refund tampering, workflow bypass, auth-boundary tests — not reachable from a scanner matrix; needs its own playbooks + reasoning. (Shannon OSS skips this entirely.)
- **Creative chaining:** explicit attack-path synthesis (below), since chains of 5+ steps + conditional branching are the known weak spot.
- **GUI-dependent flaws:** the browser agent must *see* (screenshots/DOM), not just hit HTTP.

## Build even more — beyond the current field
Ideas no surveyed OSS agent ships; these are where "best" comes from.
1. **Self-improvement flywheel.** Every solved engagement → [[Expert Iteration]] data (real wins only, like OSM's CTF loop) → periodically retrain the OSM executor. The agent gets better at *our* targets over time, locally, for free. Generalize what `ctf/rft_data.py` already does to web/network.
   - **Lessons (shipped, docs/lessons.md):** the no-training half of the flywheel for API models. A verified flag or `/writeup` offers `save how this was found as a lesson? y/n`; the redacted record becomes a `~/.osm/lessons/<kind>/SKILL.md` playbook (Signs/Steps/Dead ends/Proof), merged into the existing lesson for the kind, loaded on demand with `load`. Human gate on purpose: one bad lesson poisons later hunts.
2. **Attack-path planner over the asset graph.** Chain low-severity findings into full-compromise paths (exploit-chainer), score paths, and *demonstrate* the chain end-to-end as the evidence. This is the ARTEMIS gap (chaining) turned into a feature.
3. **Deterministic replay + auto-PoC.** Because state is a blackboard + an audit log of every command, any engagement can be replayed, debugged, and a minimal reproduction script generated automatically for the report.
4. **Engagement knowledge graph queried by the reviewer** (use the [[graphify]] approach): the reviewer reasons over the whole graph ("we have creds for host X, service Y is reachable, finding Z proves it") instead of a flat context. Doubles as the attack-path substrate.
5. **Prompt-injection defense as a headline capability** (see above) — the field is wide open.
6. **Classical planner layer** (CHECKMATE: PDDL beat LLM-native by >20%, cheaper+faster) for the deterministic parts of the plan; LLM only where creativity is needed.
7. **Learned playbook routing:** cache which (target-fingerprint → playbook) patterns paid off, bias the coverage picker toward them.

## Token economy — terse in-context, clear in code (added 2026-12-19)
Tokens are only spent by what enters the model's context. So "minimal to save tokens" splits in two:
- **Minimize ruthlessly (judged by token count, not lines):** skills/playbooks, system prompts, tool schemas+descriptions, the per-turn blackboard summary, tool output before it's stored. Paid on every call; OSM's context is small.
- **Engine source code never enters a prompt** → terse code saves no runtime tokens and hurts the many-contributors + eval-gate goals. There, minimal = simplest-that-works and readable, not cryptic.
- **Accuracy is the floor:** never shrink away the evidence gate, scope checks or validation. Rule: terse where the model reads it, clear where people read it, correct everywhere. Add a CI check on context-artifact token budgets.

## Community / many contributors (added 2026-12-19)
Context: a Discord crowd, most of them wielding their own coding agents. Scarce resource = **maintainer review attention**, not code. AI-assisted PRs arrive faster than anyone can read. Everything below protects that.

**The eval suite is the gatekeeper (the whole trick).** Because the agent is correctness-first, it has numbers: CTF/web solve rate, **false-positive rate**, cost/latency. CI runs the eval on every PR and posts the delta. Rule: a PR must **move a metric up or hold all of them**, with proof. This turns "is this good?" from an argument into a number, and AI slop fails it automatically. This is the single highest-leverage thing for a crowd.

**Narrow the contribution surface.** The modular architecture isn't just clean design — it's the collaboration plan. Carve it:
- **Open to everyone (low blast radius):** `playbooks/` (skills, like the PayloadsAllTheThings ones), `tools/` adapters, `evals/` (new targets/challenges), docs. Isolated, unit-testable, can't break the core loop.
- **RFC + core maintainers only:** the engine (planner/executor loop, blackboard, scope engine, model gateway, sandbox, evidence gate). Changes here need a short RFC issue first.
- Most people never touch the core. They add a playbook or an eval. That's the point.

**Automated gates (branch protection on `main`, required checks):**
- build + `go test` / `pytest`, lint/format.
- **eval-delta** job (solve rate + FP rate must not regress).
- **the agent's own secret-scan + scope-test** run against the diff (dogfood: the tool guards its own repo).
- No direct pushes to `main`; PR + green CI + 1 maintainer approval.
- `CODEOWNERS` routes each dir to its owner so review load spreads, not piles on you.

**AI-PR policy (explicit, in `CONTRIBUTING.md`):** "You own what your agent writes. A PR must include the eval result and a repro you ran yourself. Unreviewed agent output is closed on sight." A PR template forces: what/why, metric delta, test evidence, scope/authorization confirmation.

**Turn the crowd into a DATA engine, not a code engine (the real win).** Everyone has agents + targets. Crowd-source **(challenge, solve-trace) pairs and findings**, not patches: people point their agents at the shared private range, submit runs, verified wins feed the [[Expert Iteration]] flywheel that retrains the OSM executor. The community makes the model better even when they never write engine code. Standing "eval bounties": submit a target the agent fails → it becomes a regression test.

**Safety / legal (offensive tool, non-negotiable):**
- `SECURITY.md` + authorization policy: contributions and demos only against owned/lab/CTF targets; reject weaponized exploits aimed at named live systems, mass-targeting, or detection-evasion-for-abuse (same line the project already draws).
- **Private assets never enter the public repo:** OSM weights, HTB Academy / SANS / 0xdf / elhacker corpora are LOCAL-ONLY (see [[OSM]]); the public repo is engine + public playbooks + eval harness only. A CI check blocks large/binary/known-private paths.
- Pick a license deliberately (AGPL if you want forks to stay open; Apache/MIT for adoption — most of the field is Apache/MIT).

**Process / comms:**
- Decisions land in **GitHub** (issues, RFCs, PRs); Discord is for chat and help, not for decisions nobody can find later.
- `good first issue` / `help wanted` labels; a public roadmap board = the phases above as columns.
- A few trusted contributors become module maintainers early — delegate review or it bottlenecks on you.
- Monorepo (Go core + Python + playbooks + evals): one eval suite, atomic cross-cutting changes, one place to contribute.

**Start sequence:** (1) make the repo real — Phase 0 skeleton + eval harness committed, so there's something to gate against; (2) branch protection + CI with the eval-delta + secret/scope checks; (3) `CONTRIBUTING.md` + PR template + AI-PR policy + `CODEOWNERS` + `SECURITY.md` + license; (4) open 10–15 `good first issue`s on the open surface (playbooks/tools/evals); (5) announce the data-contribution flow (submit solve-traces + failing targets). Governance before code = premature; code+evals first, then open the gates.

## Lifted from the ChatGPT master-prompt review (added 2026-12-19)
That doc was ~90% this plan reworded as a *prompt* (defers decisions we already made; pushes 14 docs up front — skip until needed). Only these were additive:
- **Richer eval metrics:** beyond solve + false-positive + cost, also track evidence quality, reproduction-success rate, time-to-discovery, tool-call efficiency, failure/recovery rate.
- **Contributor role ladder:** member → contributor → trusted contributor → module maintainer → core. (We had maintainers, not the progression.) Build when the crowd arrives, not now.
- **Discord channels (when we open up):** announcements, dev, architecture/RFC, go-engine, python-models, tools, playbooks, evals, bug-reports, contributors, maintainers, releases.
- **Status discipline:** label every capability proposed / implemented / tested / verified — never overclaim "done".
- **Failure → regression:** a failed run is classified and turned into a held-out regression test (feeds the flywheel).

## Lifted from the ChatGPT architecture review (added 2026-12-19)
That doc (Aider/OpenCode/Cline/Goose/MCP lessons + six capabilities + token list) was ~80% this plan again: model gateway, tool runner, evidence gate, blackboard, supervisor, compaction, MCP client, eval suite. Rejected: SQLite (an outside dependency; the blackboard JSON is enough until something needs queries), the MCP Go SDK (an MCP client is a small stdlib JSON-RPC job when it's needed), its repo layout (renaming churn for no gain), and its order (code intelligence before the eval baseline). Additive:
- **Code intelligence for source audits** (Aider's repo map): index symbols and references, rank them, send a map under a token budget (Aider defaults to ~1k), then fetch only the functions a hypothesis needs: routes, auth checks, input sources → dangerous sinks. Go code via `go/ast`; other languages via an external indexer run like `rg` (universal-ctags or the tree-sitter CLI), no go.mod dependency. Serves white-box web/bug bounty and source-given CTF challenges.
- **Expose only the tools a task needs:** a tool registry with metadata, and the engine sends just the matching schemas. Moot at today's 2 tools; required before the Phase 2 tool list (nmap, ffuf, nuclei, sqlmap, ...) lands in every prompt.
- **Finding lifecycle:** each finding carries a status (untested / suspected / confirmed / rejected), a confidence, and the alternative explanations checked. Only `confirmed` (evidence-gated) reaches a report.
- **Same tasks, local vs cloud:** run the eval with Qwen4-35B and a frontier model on identical tasks; report solves, false positives, tool calls, tokens in/out and cost per solved task.

## Related
- [[AI Pentest Agents Landscape]] · [[OSM]] · [[Agent Sandbox]] · [[RAG]] · [[Function Calling]] · [[Expert Iteration]] · [[MCP]] · [[Fine-tune playbook]] · [[Prompt Injection]] · [[graphify]] · [[Business Logic Errors]] · [[Choice Log-Likelihood Scoring]]
