# Claude Code's ideas in OSM — design

Date: 2026-12-19. Status: awaiting approval.

## Intent
The user wants the techniques that make Claude Code good, applied to OSM. The source looked at
(`go-claude/claude-code`, the public anthropics/claude-code repo: built-in plugins plus the 26k-line plugin API
declaration `claude-code.d.ts`) is "© Anthropic PBC, all rights reserved", and so is the Go translation beside it.
**Ideas only: no code from either is copied or translated into OSM.** The engine itself is not in that repo; the
API declaration names its design (`session.redact`, `tool.offer`, `tool.check`/`tool.judge`, `agent.spawn`/`agent.limits`,
`prompt.section`), and that is what this design draws on.

The user picked four: hide secrets, keep long tool output, check prompt-cache reuse, and "the later set"
(tools offered per job, layered permissions, sub-agents with limits, a project instructions file).

## Constraints (from earlier decisions)
- Go stdlib only, no go.mod dependency. Linux only.
- Zero tokens until a job runs; terse wherever the model reads it.
- One-shot mode (`osm -dir/-url`) is what the eval measures: keep its trained wording unless a change is
  meant to raise the solve rate, and then the eval has the last word.
- No unprompted refusals; the jail + scope are the safety, not the model.

## Approaches considered
- **Hiding secrets:** (a) a deny-list of known secret paths (`~/.ssh`, `~/.aws`, ...): keeps everything else
  working, but misses whatever isn't on the list. (b) hide the whole real home and re-expose only what tools need:
  closes the class, but files under home outside the work folder (a wordlist in `~/`) disappear. **Picked (b)**,
  because the gap found is a class, not a path: env keys, the ssh-agent socket and app configs all leaked.
- **Long output:** (a) raise the 3,000-char cap: costs tokens on every big output. (b) keep the cap, save the
  whole output to a file the model can read with head/grep. **Picked (b)** (what Claude Code does).
- **Tools on demand:** (a) ToolSearch-style deferred loading: with 2-4 tools it adds a tool and costs more tokens
  than it saves. (b) offer each job only the tools it can use. **Picked (b) now**; deferred loading plugs into the
  same list once OSM has ~8+ tools.
- **Permissions:** (a) an LLM classifier like Claude Code's auto mode: tokens and seconds per call. (b) fixed
  rules first: a read-only command list, ask for the rest, ask when unsure. **Picked (b)**; a classifier can sit
  behind the rules later.

## Design

### 1. Hide secrets (first: a live leak)
Found: a jailed command can read `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.config` (opencode's MCP auth header, gh
tokens), browser profiles and `/media`; it inherits osm's environment (any exported API key); and it can **use
the ssh-agent** (`SSH_AUTH_SOCK`; tested: `ssh-add -l` exits 0 inside the jail). With a hosted model, anything a
command prints goes to that provider.
- **Environment:** `--clearenv`, then set only `PATH`, `HOME` (the jail home), `LANG`, `TERM`, `USER`, `LOGNAME`.
- **Filesystem:** tmpfs over the real `$HOME`, `/media`, `/mnt`, `/run/media`, `/run/user/<uid>`. Then read-only
  binds of every `$PATH` folder under `$HOME` and `~/.local/lib` (the trained helpers `bf`/`xorbrute`, pwntools),
  then the read-write work folder and jail home, as now. A work folder inside a hidden tree stays reachable
  (bound after the tmpfs). The existing hide list (`~/.osm`, the flag memory) becomes covered by the home tmpfs.
- **Outbound masking (hosted APIs only):** before a request goes to a provider with a key, the copy sent has
  key-shaped text replaced by `[masked]`: PEM private-key blocks, `sk-…`, `gh[pousr]_…`/`github_pat_…`,
  `AKIA…`, `xox?-…`, `AIza…`, and the exact values of the configured providers' keys. Local servers get the
  text unchanged (it never leaves the machine). The blackboard keeps the raw output, so the evidence gate is
  unaffected.
- Tests: a file in a fake home is unreadable in the jail; a `$PATH` tool under home still runs; an exported
  `*_API_KEY` and `SSH_AUTH_SOCK` are absent; the work folder inside a hidden tree works; a hosted request body
  carries `[masked]` where the tool output had a key, a local one the original.

### 2. Keep long tool output
When a command's output passes 3,000 chars, the whole kept output (up to the existing 1 MiB cap) is written to
`<jail home>/out/<run>/<n>.txt`, and the model sees the trained line plus the path:
`... [N more chars truncated; all of it: PATH]`. The folder is removed when the run (one-shot) or the
conversation (chat) ends. A flag the model then greps out of the file is ordinary tool output, so the gate
accepts it. Test: long output writes the file, the note names it, a later jailed `cat` of that path works.

### 3. Prompt-cache check
Measure before changing anything: one real 3-step job against the local llama-server through a logging proxy
that records `timings.cache_n` / `prompt_n` per request. If later steps reprocess most of the prompt, find what
changes the request's beginning and fix it; if not, record the numbers in `PLAN_CTF.md` and change nothing.
Known and outside OSM: the single server slot is shared with opencode, so the two evict each other's cache
(`-np 2` on llama-server avoids it; the user's call).

### 4a. Tools offered per job
The engine sends only the tools a job can use: `http_request` only when the jail has network. On a file job it
can only fail, so hiding it saves its schema on every step and a wasted call. One condition where the schema is
built. Affects one-shot file jobs: the eval confirms it doesn't cost solves.

### 4b. Layered permissions (chat)
`/mode yolo|auto|ask`, per session, default `yolo` (today's behaviour: everything runs inside the jail). Layers
in order: the scope rule (deny, as now) → the mode: `yolo` runs all; `auto` runs read-only commands and asks for
the rest; `ask` asks for every call → a command the rules can't classify asks (fail closed). Read-only = a fixed
list (`ls cat head tail file strings xxd grep find base64 sha256sum ...`) with no redirection, `-exec`/`-delete`,
or command substitution. The ask line: `run: <command>  [y]es [n]o [a]lways (this session)`; a no answers the
model `(not run: the user declined)`. The engine asks through a callback in its config (nil = run, as in
one-shot); the chat answers it from the key loop that already runs during a job. One-shot keeps running
unattended (the eval needs it).

### 4c. Sub-agents with limits (chat)
A `delegate` tool in the chat: `{"task": "..."}` runs a child turn with a fresh context (identity + task + "end
with a short report"), the same jail, scope, blackboard and audit (so the gate can verify a flag the child
found), its own step limit (8) and no `delegate` of its own (no nesting). Its calls and tokens count toward the
job's caps (60 calls, 100k tokens), so a child can't exceed what the job may spend. Its report, capped at 3,000 chars, is
the tool result; its tool calls show indented in the transcript. Purpose: a long exploration's noise stays out
of the main context. Sequential (one server slot). Not offered in one-shot (the trained tool list).

### 4d. Project instructions file (chat)
At a conversation's first job, if the work folder has `OSM.md`, its first 4 KB join the system message and the
chat shows `loaded OSM.md (N chars)`. Nothing when absent (zero tokens). **Not `AGENTS.md`/`CLAUDE.md`**: OSM works
inside target and challenge folders, and a file with those common names in a cloned target is attacker text
(prompt injection); `OSM.md` is the user's own. Not in one-shot (challenge folders are untrusted).

## Order
1 (live leak) → 3 (measure) → 2 → 4a → 4d → 4b → 4c. Each lands with its tests and its own commit. Changes the
model sees in one-shot (2, 4a) get a real-model smoke run on the scratch challenges now, and the eval later.

## Not doing
Code from the Claude Code repo or its Go port; a plugin/hook bus; telemetry; an LLM permission classifier;
ToolSearch deferred loading before ~8 tools; parallel sub-agents (one server slot).

## Left to the builder
Exact read-only command list; the masking regexes' final form; UI wording.
