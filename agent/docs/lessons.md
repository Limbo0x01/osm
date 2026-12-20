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
   `UUID`, long values `VALUE`. The model never sees a secret, and lessons travel between
   programs without leaking one.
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

## Code

`internal/lessons` — `redact.go` (deterministic masking), `lessons.go` (record → transcript →
draft/merge prompts, `KindOf`/`NormalizeKind`, `Write`/`List`/`FindByKind`/`Forget`).
`cmd/osm/writeup.go` — `lessonOffer` (chat, after Gate and `/writeup`), `skillsForget`.
`cmd/osm/main.go` — `-lesson` flag. Tests: `internal/lessons/lessons_test.go` (redaction,
roundtrip, draft→merge against a fake server) + `TestLessonOfferWritesTheLesson` in
`cmd/osm/chat_test.go` (pty-free rig, y/n flow, leak assertion).

Live-tested 2026-12-20 against the 8101 target: solve → `y` → redacted `disallow-robot`
lesson on disk; second run merged into the same file; `/lessons` + `forget` verified.
