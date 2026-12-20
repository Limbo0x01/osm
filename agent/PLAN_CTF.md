---
tags: [project, offsec, ai, plan, ctf]
date: 2026-12-19
---
# Agent Build — CTF Phase (buildable spec)
Phase 1 of the OSM cyber agent. Overview + rationale: [[Agent Build Plan]]. Ecosystem lessons: [[AI Pentest Agents Landscape]]. **Read [[Agent Build Plan]] first.**

> **For the agent picking this up:** build the engine in **Go from day 0**, **rewriting** the existing Python CTF agent (`../scripts/qwen_agent.py`) into it. Work **only in this directory** (`/home/limbo/claude/OSM/agent`) for new code and docs; read `../scripts`, `../osm`, `../ctf` to mine logic but don't wander further. Minimal code, no speculative abstractions, correctness never cut. Inspect the repo before trusting any path here.

## Goal (done when)
The engine drives the **existing** CTF harness at **≥ current Python solve rate**, and:
- every reported solve passes the **evidence gate** (flag present in a real tool output for an in-scope target),
- **scope + audit** are enforced in code,
- engagement **state lives outside the chat context** (resumable),
- a **PR eval-delta** check runs in CI (solve rate + false-positive must not regress).
Only then start [[Agent Build — Bug Bounty Phase]].

## Language: Go from day 0 (rewrite)
The engine is Go from the start; we rewrite the Python agent's loop into it. Decision + rationale in `PLAN.md`. Python stays **only as services behind HTTP/subprocess** (model, RAG, eval oracle, training) — the Go agent calls them, never embeds them. Trade accepted: throw away the working Python loop, slower Phase 1, in exchange for one Go codebase and no later migration.

## Mine these for logic, call these as services (repo root `..`; inspect before trusting)
Reimplement in Go (read the Python, don't call it):
- `../scripts/qwen_agent.py` (~1100 lines): the loop, tool execution, **flag verifier** (push back on a flag absent from tool output), **LoopGuard/near-dup**, bubblewrap jail cmd, `fit()` context trimming, CTF prompt, read-only auto-approve, step cap. This is the behaviour spec for the Go port. Solve ~80%.
- `../osm/agent_tools.py`: trained-in tool schemas (`run_shell`, `http_request`, `search_kb`, `lookup_cve`). **Copy the strings verbatim** into Go — the model learned them; do not reword.

Call as-is, don't rewrite (Go → HTTP/subprocess):
- **Model**: llama.cpp OpenAI-compatible endpoint. Go calls it over HTTP.
- **RAG** (`../osm/rag.py`): wrap as a tiny local HTTP server (`search_kb`, `lookup_cve`); Go calls it. (Reimplementing embeddings/index in Go = no payoff, skip.)
- **Eval oracle**: `../ctf/env.py` (sandbox + leak-free self-check, 38 kinds), `../ctf/ctf_eval.py` (24 kinds × fresh seeds, 5 held out), `../ctf/rft_data.py` (wins → training data). The Go agent is the *thing under test*; the harness scores it. Add a thin runner so `ctf_eval` can invoke the Go binary.

## What to add (the engine primitives, smallest version)
1. **Evidence gate — generalize the flag verifier.** A solve/finding is accepted only if its evidence substring is in a logged tool output for an in-scope target. Record accepted AND rejected (with reason) — never silently drop. This is the one primitive to get right first.
2. **Blackboard / state store (`state.json`), source of truth, not the chat log.** Hold: scope, assets, tool-execution records (id, cmd, output hash), hypotheses, findings+evidence, tasks done/pending, failed attempts+reason. Inject a short rendered summary each turn instead of `fit()` dropping old messages. Makes runs resumable.
3. **Scope engine in code.** Resolve every host in shell/HTTP args (incl. decimal/hex IP forms) against the allowlist before exec; reject truncated/empty args. (CTF scope = the sandbox target; keep the check general for Phase 2.)
4. **Audit log.** Append-only: every command + output hash + decision. Kill switch.
5. **Supervisor (reuse + extend):** keep LoopGuard; add an **adviser** (repeat/stuck → inject a `search_kb` hint or force a different technique) and hard tool-call/step/token caps.
6. **Observations carry an execution id** — the model may cite ids, never invent output ("soliloquizing" guard).

## Repo layout (Go, in THIS dir `/home/limbo/claude/OSM/agent`)
```
go.mod
cmd/osm/main.go       # CLI entrypoint (run a challenge, --eval mode)
internal/
  loop/               # plan→execute→tool→state→verify cycle (port of qwen_agent.py)
  blackboard/         # state.json read/write + per-turn summary render
  scope/              # host resolution + allowlist  (+ _test.go)
  evidence/           # generalized flag/finding verifier  (+ _test.go)
  audit/              # append-only log + kill switch
  supervisor/         # LoopGuard + adviser + caps
  model/              # client for the llama.cpp OpenAI endpoint
  tools/              # run_shell/http_request/search_kb/lookup_cve + output parsers
scripts/              # tiny Python shims: RAG server, eval runner that invokes the Go binary
```
New code lives here only. `../osm`, `../ctf`, `../scripts` are read for logic/kept as services — don't copy them in.

## Backlog (order; each ends with its test/eval, nothing extra)
1. `go.mod` + `cmd/osm` skeleton + `internal/model` client hitting the llama.cpp endpoint (smoke test: one completion).
2. Python shim so `../ctf/ctf_eval.py` can invoke the Go binary; emit `{solve_rate, fp_rate, n}` JSON → commit the **baseline** number. (Gate needs this first.)
3. `internal/scope` + `_test.go` (IP-form + lookalike cases).
4. `internal/evidence`: port + generalize the flag verifier; test a known solve and a fabricated flag.
5. `internal/tools`: the 4 tools (schemas verbatim from `../osm/agent_tools.py`) + RAG via the Python shim + sandbox exec (port the bubblewrap jail cmd).
6. `internal/blackboard`: `state.json` + per-turn summary; run resumable.
7. `internal/loop`: the cycle through blackboard + scope + evidence + audit (behaviour from `qwen_agent.py`).
8. `internal/audit` + kill switch; `internal/supervisor` (LoopGuard + adviser + caps).
9. CI: build + `go test`, run the eval, post solve/FP delta, fail on regression; secret/scope scan on the diff.
10. Run the eval; confirm **≥ baseline (~80%)**. Exit criterion met → `PLAN_BUGBOUNTY.md`.

## Working rules (from PLAN.md)
- Smallest change that fully works; name what you skip; no abstraction/dep/config nobody asked for.
- Token economy: terse where the model reads it (prompts/schemas/state summary), clear in engine code, correct everywhere.
- Evidence-driven: never invent results or claim "done" untested. Label capabilities proposed/implemented/tested/verified.
- Don't assume prior plans are current — revalidate against the repo. Stay in this working directory.

## See also (in this dir)
- `PLAN.md` (overview + decisions) · `PLAN_BUGBOUNTY.md` (next phase) · `RESEARCH_landscape.md` (the agents studied + lessons)

## Status — Phase 0 engine skeleton (2026-12-19)
Built in Go (`go.mod` module `osm`, Go 1.22): backlog items 1–8. **Not done yet:** 9 (CI), 10 (eval ≥ baseline, think-on run).

## Baseline — 2026-12-20, `ctf/go_eval.py`, Qwen4-35B-A3B (muse-glimmer-1.5, 8001, no-think)
24 kinds × n=3, seeds 1000+, 4 workers, max-steps 8 × attempts 3. `experiments/go_eval_baseline-not-think.jsonl`.
**solved 93.1% (67/72), found 100%, fp_rate 0.0.** Crypto 1.0, forensics 1.0, web 0.848. Held-out kinds 1.0.
Weak: comment 1/3, header 1/3, jsfile 2/3 — all misses are `found=1` at the 24-step cap: the model sees the
flag and keeps probing instead of answering. Next: think-on run, then step-budget/answer-when-you-have-it work.

| Piece | Where | Status |
|---|---|---|
| model client: any OpenAI-compatible endpoint, local llama-server (`--jinja`, tuned sampling) or hosted API (`$OSM_API_KEY`, `-model`, portable fields only) | `internal/model` | tested; **verified live** both modes (Qwen4-35B; API mode = llama-server with `--api-key`): b64 + git solved each, keyless call refused (401, exit 2) |
| scope engine (all inet_aton IP forms, IPv4-mapped v6, userinfo/lookalike hosts, `$()`/backticks/`bash -c`/heredocs, CIDR ⊆ scope, no DNS) | `internal/scope` | tested; all 70 `ctf/env.py` reference solutions pass |
| evidence gate (flag verifier ported + "typed by the model" rule; accept + reject recorded) | `internal/evidence` | tested |
| tools: CTF_TOOLS verbatim minus `search_kb` (no RAG for now, 2026-12-19), bwrap jail (`--unshare-net` unless `-url`, prlimit, pgid kill, hides `~/.osm` + `~/.osm_agent_flags.json`) | `internal/tools` | tested (real bwrap) |
| blackboard `state.json` (execs w/ id+sha256, verdicts, blocked) + summary on compaction/resume | `internal/blackboard` | tested |
| audit log (append-only JSONL, 0600) + kill switch (`~/.osm/KILL`, SIGINT/SIGTERM) | `internal/audit` | tested |
| supervisor: LoopGuard guards, call/token caps (KB adviser removed with RAG) | `internal/supervisor` | tested |
| interactive chat (`osm` with no task): inline terminal UI built in-house (raw mode, keys, line editor, picker), `/models` `/connect` `/new` `/ctf` `/think` `/steps` `/scope`, providers in `~/.osm/config.json` (opencode shape, 0600), zero model requests until a job | `cmd/osm/chat.go`, `internal/term`, `internal/config` | tested (scripted keys + fake model, race detector); **verified in a real pty against Qwen4-35B-A3B**: b64, xor, git ✓ verified. Also: OSM identity line (plain chat only), streaming + thinking/writing status, markdown, `!cmd`, saved history, `/compact`, `/resume`, Esc, type-ahead, multi-line, wide characters. Network jobs refused while the model server exposes llama-server `--tools` (host-shell escape) |
| Claude Code's ideas (design: `docs/superpowers/specs/2026-12-19-claude-code-ideas-design.md`): the jail hides your home, other disks and the session's sockets (ssh-agent), starts with an empty environment, keeps `$PATH` tools and pip `--user` packages readable; hosted requests mask key-shaped text and every configured key; output past 3,000 chars is saved whole (`all of it: PATH`); `http_request` only on network jobs; chat: `OSM.md`, `/mode yolo\|auto\|ask`, `delegate` helper with its own context | `internal/tools`, `internal/model`, `internal/loop`, `cmd/osm` | tested; jail checked with the real binary (no `~/.ssh`, no key variables, `ssh-add` fails; bf, xorbrute, pwntools work). Real-model run (Qwen4-35B-A3B, llama-server `-np 1`, 2026-12-19): 14 file kinds at seed 1000 + a long-output challenge, 15/15 solved after the flag-pick fix (caesar had reported the quoted ciphertext). Prompt cache: 50/50 follow-up requests reused the whole earlier prefix (llama-server `timings.cache_n` = previous prompt + reply − 1 token), 80% of prompt tokens from cache; only a job's first request (~300 tokens) starts cold. The saved-output note appeared once; the model re-read the original file instead. **Not yet:** the eval |
| loop + CLI (`osm -dir/-url/-task/-resume`, exit 0/1/2) | `internal/loop`, `cmd/osm` | tested; **verified e2e**: 6/6 `ctf/challenges.py` kinds (seed 1000) solved with Qwen4-35B, flags = oracle; out-of-scope bait blocked |

Run: `go test ./...` · `go build -o osm ./cmd/osm` · chat: `cd <challenge folder> && osm`, then `/models` · one-shot with a local model: `llama-server -m X.gguf --jinja -c 16384 --port 8090`, then `osm -dir ...` (default `-endpoint http://127.0.0.1:8090/v1`; **not** Qwen4 `run.sh`: it enables `--tools all`, host shell tools) · hosted API: `OSM_API_KEY=... osm -endpoint https://api.openai.com/v1 -model NAME -dir ...` (key only from the env).
Known limits (shortcut comments in code): hosts hidden in variables/code aren't seen by scope (sandbox net isolation is the backstop); jail keeps the rest of the host FS readable; caps reset on `-resume`. Not ported (interactive-only): REPL, batch dirs, flag memory file, `--ctfd`, llama-server autostart. The OSM 1.7B solve rate is unmeasured until item 2.
