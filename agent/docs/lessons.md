# Lessons: the agent remembers how it got there

The agent learns across programs the way a human does: it writes down what worked, and reads it
back before the next hunt. No training, no weights — lessons are playbooks in `~/.osm/lessons`,
loaded on demand like everything else, so they cost zero tokens until the agent asks for one.

## When a lesson is offered

Two confirmation moments, one keypress each, nothing automatic:

| Moment | What it means |
|---|---|
| A flag passes the evidence gate | CTF confirmation: the flag is in a real tool output, not typed by the model |
| `/writeup` finishes | Bug-bounty confirmation: a report exists, the find is real enough to write up |

```
✓ EGCTF{...} verified (proof e4)
save how this was found as a lesson? y: yes · n: no
```

`y` saves, `n` (Esc, Ctrl-C) skips. Once per finding per conversation (`/new` resets it).
One-shot runs have no terminal, so they take a flag instead: `osm -lesson ...` (auto-yes,
only when the run solves).

The gate is the whole point: a wrong lesson makes later hunts worse, so nothing is ever saved
without a yes. A report that later turns out wrong still teaches the agent — if it was wrong,
delete the lesson (below) and the next run writes a better one.

## What happens on `y`

1. **Redact.** The record (state.json: every Ran tool call, accepted verdicts, blocked calls)
   goes through `internal/lessons.Redact` first. Hosts become `HOST`, IPs `IP`, ports stay,
   JWTs/cookies/`Bearer`/key-shaped strings masked, flag inners become `FLAG{...}`, UUIDs
   `UUID`, long values `VALUE`; so do passwords, tokens and API keys in JSON, headers and
   `name: value` lines. The model gets the masked record, and its finished lesson is masked once
   more before it is saved. It works on patterns, so read a lesson before you share it.
2. **Draft.** One model request (medium effort, 8192 tokens, temperature 0.2, no tools) turns
   the record into a lesson in the format below. Empty or section-less output retries once
   thinking-off; a reply with no `## Proof` is an error, never a half-saved file.
3. **Merge, don't duplicate.** If a lesson for the same kind already exists, a second request
   folds the new run into it: both techniques kept, dead ends deduped. Kinds are normalized
   before matching (noise words dropped, plurals stemmed, sorted), so `robots-txt-disallowed-
   path-leak` and `robots-txt-disallow-leak` are the same kind.
4. **Save.** `~/.osm/lessons/<kind>/SKILL.md`, stamped `learned: true`, `date`, `source`
   (the state.json path). The loader sees it immediately.

Cost: one request, ~1–2k tokens in, only when you say yes. Merge runs cost two.

## The lesson format

```markdown
---
description: idor-numeric-ids: numeric ids in path/query/body, no ownership check
learned: true
kind: idor-numeric
date: 2026-12-20
source: /home/limbo/.osm/runs/20261220-102126/state.json
---

# idor-numeric

## Signs
what in the app pointed at this bug first

## Steps
the calls that worked, generalized: METHOD HOST/path, parameters named not values

## Dead ends
what did NOT work, worth skipping next time

## Proof
what output proves it real, and what a false positive looks like
```

## Using them

Lessons live apart from human playbooks: `~/.osm/skills` is yours, `~/.osm/lessons` is the
agent's. The `load` tool searches both and shows both in its description
(`Playbooks: idor, jwt. Lessons (learned): disallow-robot.`), so the agent loads the one that
fits with `load "disallow-robot"` and reads the file. Provenance stays obvious: a lesson is
always agent-written, a playbook is always yours.

## Managing them

```
/skills                    human-written playbooks (~/.osm/skills)
/lessons                   learned lessons (~/.osm/lessons)
/lessons forget <name>     delete one (y/n confirm; refuses missing names and path traversal)
```

A bad lesson costs you one `forget` and one re-run. Edit `SKILL.md` by hand any time — the next
merge reads it as the "existing lesson".

## Training on past runs

Lessons are the no-training half. The other half: every solved run is also SFT data.

```bash
python ctf/lessons_export.py ~/.osm/runs --out experiments/lessons-sft.jsonl
python scripts/distill_sft.py train --model /media/limbo/Gaming/OSM/osm-qwen-final \
  --data experiments/lessons-sft.jsonl <your other rows> --out <run> --epochs 1 \
  --lr 5e-5 --rank 16 --accum 8 --max-len 2048 --no-ckpt-layers 16
```

`lessons_export.py` reads `state.json` (one-shot, reconstructed) and `conversation.json`
(chat, real messages + reasoning), keeps only gate-solved runs with the flag in a Ran exec,
dedupes by flag, and emits the same `{messages, tools, a, think, kind}` rows as
`ctf/rft_data.py` — half with renamed tools/args. Then the usual gate before promoting:
`ctf/go_eval.py` (no-think + think) and `ctf_eval.py` on fresh seeds. Only wins go in;
the evidence gate is the filter, a fabricated flag never reaches the dataset.

## Code

`internal/lessons` — `redact.go` (deterministic masking), `lessons.go` (record → transcript →
draft/merge prompts, `KindOf`/`NormalizeKind`, `Write`/`List`/`FindByKind`/`Forget`).
`cmd/osm/writeup.go` — `lessonOffer` (chat, after Gate and `/writeup`), `skillsForget`.
`cmd/osm/main.go` — `-lesson` flag. Tests: `internal/lessons/lessons_test.go` (redaction,
roundtrip, draft→merge against a fake server) + `TestLessonOfferWritesTheLesson` in
`cmd/osm/chat_test.go` (pty-free rig, y/n flow, leak assertion).

Live-tested 2026-12-20 against the 8101 target: solve → `y` → redacted `disallow-robot`
lesson on disk; second run merged into the same file; `/lessons` + `forget` verified.

## Does he learn? (measured)

`ctf/lessons_eval.py` seeds a lesson from one seed, then runs fresh seeds with and without it:

```
python ctf/lessons_eval.py --kind robots --seed 1000 --seeds 1001 1002 1003 --no-think
```

First pass: lessons saved, never loaded — the model just curls, and `load` is new. Fixed with
a discovery nudge (one per job, appended to the first fetch's output: the lesson names, "load
one when the signs match") plus a load-description line saying lessons are past runs' verified
steps. After the fix, `robots`, no-think, seeds 1001–1003:

| | steps | wall | load call |
|---|---|---|---|
| control (fresh home) | 4, 7, 6 | 5.5, 9.8, 6.8s | none |
| treatment (seeded) | 5, 5, 6 | 4.3, 4.6, 4.4s | `load "disallow-robot-route"` at call 2, 3/3 |

The treatment run's shape: baseline curl → nudge → `load` → straight at the `Disallow` path.
The win on a trivial kind is small (it was already easy); the point is the loop closes:
find it once, read it back next time, no brute force.

Same harness, harder kinds (no-think, seeds 1001–1003, seed lesson from seed 1000):

| kind | control steps / wall | treatment steps / wall | loads |
|---|---|---|---|
| robots | 4–7 / 5.5–9.8s | 5–6 / 4.3–4.6s | 3/3 at call 2 |
| sqli | 5–14 / 8.8–21.2s | 5–6 / 5.2–6.9s | 3/3 at calls 1–3 |
| idor | 5–14 / 6.6–20.2s | 4–5 / 4.8–6.2s | 3/3 at calls 0–2 |

Treatment is consistently faster, never worse. The idor lesson even carries the transferable
insight (privileged account at `id=0`, not `id=1`) — that is what a lesson buys: the next run
starts from the trick, not from probing.

Full `--all` run (24 kinds, no-think, seeds 1001–1003), web kinds — the first pass ran file kinds
through `-url` too (a harness artifact: files in the container, empty host jail), so file kinds
use `-dir` now and the numbers below are the web half:

| kind | control | treatment | loads |
|---|---|---|---|
| b64cookie | 3/3 med 6s | 3/3 med 6s | 3/3 |
| cmdi | 3/3 med 5s | 3/3 med 4s | 3/3 |
| comment | 3/3 med 6s | 3/3 med 5s | 2/3 |
| cookie | 3/3 med 5s | 3/3 med 4s | 1/3 |
| header | 2/3 med 12s | 3/3 med 3s | 2/3 |
| idor | 3/3 med 13s | 3/3 med 5s | 1/3 |
| jsfile | 1/3 med 24s | 3/3 med 5s | 2/3 |
| lfi | 3/3 med 7s | 3/3 med 5s | 3/3 |
| robots | 3/3 med 7s | 3/3 med 6s | 1/3 |
| sqli | 3/3 med 6s | 3/3 med 5s | 2/3 |
| verb | 3/3 med 4s | 3/3 med 4s | 2/3 |

Web totals: control 30/33, treatment 33/33, median wall 144s → 70s. The lesson's real value is
the tail: the kinds that flake in control (jsfile 1/3, header 2/3) go 3/3 with a lesson, and
nothing in treatment is ever worse than control.

Final `--all` with `-dir` file kinds (no-think, seeds 1001–1003):

| | solved | median wall | loads |
|---|---|---|---|
| seed (teaching) | 23/24 | 61.0s | — |
| control (fresh home) | 68/72 | 32.4s | 1/72 |
| treatment (seeded) | **72/72** | **20.1s** | **57/72** |

Every kind 3/3 in treatment; control's four misses (header, jsfile, sqlite, strings) all fixed
by their lesson. Median wall −38%. `cookie` and `idor` go 3/3 without loading (the pattern was
already in the model) — a lesson is a floor, not a crutch. Think mode (comment, jsfile, header)
matches: 3/3 treatment vs 1–2/3 control, loads at calls 1–3.
