# Agent features for bug bounty and pentest — design

Date: 2026-12-20. Status: approved in conversation (the 13 ideas, the "you drive / the model drives" split, 4 batches).

## Intent
OSM's chat is the bug-bounty and pentest mode: people connect a hosted API or a local model and work a target
with it. The user wants the agent to carry more of that work itself, and wants every command's help to show a
real example of what it is for. Ideas only: nothing is copied from Claude Code's source (public docs and the
public plugin API name the ideas; the leaked source is not used).

## Decisions from the user (2026-12-20)
- The audience is bug bounty / pentest with any model. The trained OSM 1.7B no longer limits the chat's design.
- One-shot (`osm -dir/-url`, and `/ctf` wording) stays as the CTF option, unchanged. Everything here is chat.
- The model drives the work tools (files, tasks, skills, jobs, MCP). The user drives the control commands
  (`/plan`, `/checkpoint`, `/undo`, `/hooks`, `/memory`, `/writeup`, `/context`, `/skills`, `/mcp`, `/jobs`).
- `/help` shows, per command, what it does and a real example.
- Build in 4 batches, each tested, committed, and checked on the user's Glimmer server (:8001).

## Constraints (earlier decisions, still in force)
- Go stdlib only; no go.mod dependency. Linux only (bwrap jail).
- Zero tokens before a job; nothing extra in the prompt until the model asks for it.
- The jail and scope are the safety. No refusals added to prompts.
- Accuracy floor: the evidence gate, scope checks and validation are never cut.

## Approaches considered
- **How new tools reach the model.** (a) Offer all of them always: simplest, but ~1,000–1,800 more tokens on
  every step, and an MCP server like IDA's adds ~80 schemas. (b) One small `load` tool whose description names
  the groups and skills; a call adds that group's schemas for the rest of the conversation. (c) The engine guesses
  tools from the message's words: no model step, but it guesses wrong and the model can't fix it. **Picked (b).**
  Cost: one extra step the first time a group is needed, and one prompt-cache miss per load (the tool list sits
  at the prompt's start).
- **Where file tools run.** (a) Inside the jail, through a helper binary: same view as run_shell, but the osm
  binary sits under the hidden home. (b) In Go, limited to the two folders the jail can write (work folder, jail
  home), symlinks resolved first. **Picked (b):** no path outside those two is reachable, so hidden files stay
  hidden; anything else is still readable with run_shell.
- **Checkpoints.** (a) git stash/commit: the work folder is often not a repo. (b) A plain copy into the run
  folder. **Picked (b)**, with a size cap.
- **Hooks' answer.** (a) Exit code: 0 runs, anything else blocks with the hook's output as the reason. (b) A JSON
  reply. **Picked (a):** any script works; a broken hook blocks (fails closed).
- **MCP.** (a) An MCP SDK: a dependency. (b) JSON-RPC over stdio and streamable HTTP in stdlib. **Picked (b).**

## Design

### Shared: the `load` tool (deferred tools)
Offered in the chat beside run_shell (+ http_request with network) and delegate. One parameter, `name`.
Description, built per conversation and only naming what exists:
`Load more tools or a playbook into this conversation. Tools: files (read, edit, write, grep, glob), tasks (a step
list), jobs (long commands in the background), memory (notes from earlier sessions), mcp <words> (search the
connected servers' tools, e.g. "mcp decompile"). Playbooks: idor, sqli, xss.`
- A group name adds its schemas to every later step of the conversation; the result names what was loaded.
- A playbook name returns that skill's text (below).
- `mcp <words>` connects the configured servers (first use only), and loads up to 8 tools whose name or
  description contains every word; the result lists them with one line each.
- Unknown name: the result lists what can be loaded.
- What must survive lives in the conversation itself: `/compact` keeps every `load` call and the latest `tasks`
  call (each with its result, other calls of the same reply dropped), so `/resume`, which reads only the saved
  messages, gets the loaded groups and the task list back from them. `/new` starts with neither.
- Calls to a tool that isn't loaded get `(not loaded: load "<group>" first)`.

### Batch 1

**File tools** (group `files`). Paths are relative to the work folder or absolute inside it or the jail home;
anything else: `(outside the work folder: use run_shell)`. Symlinks resolved before the check.
- `read {path, offset?, limit?}`: numbered lines, default 200 lines, output capped like run_shell (3,000 chars,
  the rest spilled to a file the note names).
- `edit {path, old, new}`: `old` must occur exactly once; otherwise `(old text found N times: give more context)`.
- `write {path, content}`: creates folders as needed, overwrites.
- `grep {pattern, path?}`: Go regexp over text files under path (default the work folder), `file:line: text`,
  at most 100 matches, files over 2 MB skipped.
- `glob {pattern}`: names under the work folder matching the pattern; `**` matches any number of folders.
- read/grep/glob count as read-only (they run in plan mode and `/mode auto` without asking); edit/write ask in
  `ask`, `auto` and are refused in `plan`. Every call goes through the supervisor, blackboard and audit like
  run_shell; read/grep outputs are evidence (a flag or token read from a file passes the gate).

**Task list** (group `tasks`). `tasks {items: [{text, done}]}` replaces the whole list. The engine keeps it in the
blackboard, and the state summary (the engine's own compaction when the context fills) includes it; `/compact`
and `/resume` keep it through the conversation (above). The chat prints the list when it changes
(`☐`/`☑` lines). `/tasks` shows it.

**/context**: the context window, part by part, estimated at 4 chars per token and marked `≈`: system message,
the conversation's text, tool results, tool schemas (loaded groups), and the real total from the last reply. It
names the three largest tool results and what `/compact` would free.

**Help with examples**: each command has a detail line and an example line. `/help` prints both; `/help <cmd>`
prints one. The suggestion popup keeps the one-line detail.

### Batch 2

**Skills / playbooks**: `~/.osm/skills/<name>/SKILL.md`, the user's own only (not the work folder's: it may be the
target's text). The file's first line is its description. `load {name}` returns the text (first 4,000 chars) and
the folder path; the folder is shown read-only in the jail, so its scripts run. `/skills` lists name and
description, or says how to add one when there are none. The repo ships one example under
`agent/docs/skills/idor/SKILL.md` for people to copy.

**Long-term memory** (group `memory`): `~/.osm/memory/notes.md`, one note per line. `load memory` returns the
notes (first 4,000 chars) and adds `remember {note}`, which appends one line. `/memory` lists them, `/memory add
<text>`, `/memory forget <n>`. Nothing is read until loaded.

**/writeup [file]**: one model request without tools: the task, accepted findings, and the evidence calls
(inputs and outputs, shortened) from the blackboard, with the instruction to use only that evidence and mark
anything unverified. A flag conversation gets a CTF writeup (challenge, steps, flag); any other gets a bug report
(title, severity, affected URL/endpoint, steps to reproduce with exact requests, evidence, impact, fix). Saved to
the work folder as `writeup-YYYYMMDD-HHMM.md` (or the given file); the chat prints the path.

**Plan mode**: `/mode plan`, or `/plan <task>` for one message. Only read-only calls run (the `/mode auto`
read-only rules, the files group's reads, MCP tools marked read-only, GET/HEAD requests); everything else gets
`(not run: plan mode: only looking. Put this step in the plan.)`. The job's message gets one added line: `Plan
mode: look with read-only tools, then reply with a numbered plan; change nothing.` After the answer the chat
asks `carry out this plan? y: yes · n: no`; yes switches back to the previous mode and sends `Carry out the plan
above.`

### Batch 3

**Background jobs** (group `jobs`). Same scope check, mode question, jail and limits as run_shell, but no 120 s
timeout (a 2 h cap):
- `job_start {command}` → `job 2 started; log: <path>`.
- `job_check {id, wait?}`: waits up to `wait` seconds (max 120) for it to end, then status (running / exit code),
  run time and the log's last 40 lines (capped). Its output is evidence.
- `job_stop {id}`.
- `/jobs` lists them; `/jobs stop <n>`. Jobs are killed when the conversation ends (/new, /exit, /resume).

**Checkpoints**: `/checkpoint` copies the work folder into the run folder (`checkpoints/<n>`); refused over
1 GB or 20,000 files, with the reason. The first job of a conversation makes one automatically, so the folder's
starting state can always come back. `/undo` asks to confirm, then puts the work folder back as it was at the
latest checkpoint (files added since are removed); `/undo list` shows them, `/undo <n>` picks one.

**Hooks**: in `~/.osm/config.json`:
`"hooks": {"before": [{"tool": "run_shell", "run": "~/bin/check.sh"}], "after": [{"tool": "*", "run": "..."}]}`.
A hook runs in the user's own shell (not jailed: it is their script), gets the call as JSON on stdin
(`{"tool", "input"}`, plus `"output"` after), 30 s limit. Before: exit 0 runs the call; anything else blocks it,
and the hook's output is the reason the model sees. After: the hook's output, if any, is added to what the model
sees as `[hook] ...`. `/hooks` lists them, with an example when there are none.

### Batch 4

**MCP client**: servers in `~/.osm/config.json`:
`"mcp": {"burp": {"url": "http://127.0.0.1:9876/mcp"}, "ida": {"command": ["uv", "run", "--project", "...", "idalib-mcp", "--stdio"]}}`.
- Transports: stdio (newline-delimited JSON-RPC) and streamable HTTP (POST; a JSON or `text/event-stream`
  reply; the `Mcp-Session-Id` header kept). Handshake `initialize` → `notifications/initialized` → `tools/list`.
- Nothing starts until `load mcp <words>` (zero tokens, no process). Tools are named `mcp__<server>__<tool>`
  with the server's input schema.
- Results: text content joined; other content noted as `[image]`/`[resource]`; capped and spilled like
  run_shell; recorded as evidence.
- Safety: MCP servers run outside the jail, by design (Burp and IDA need the host). Every URL in a call's
  arguments is checked against the scope; one outside blocks the call. A tool marked `readOnlyHint` counts as
  read-only for `/mode auto` and plan mode; all others ask in `ask`/`auto` and are refused in plan mode.
- `/mcp` lists servers, connected or not, and their tool counts; `/mcp add <name> <url | command...>` saves one.
- Servers stop when osm exits.

### Already there
The sub-agent (`delegate`) and `/mode yolo|auto|ask` exist; they get help examples, and plan mode joins `/mode`.

## Testing
Each feature: unit tests where the logic lives (path checks, edit uniqueness, glob `**`, hook exit codes, MCP
framing against a fake server, checkpoint copy and restore), and a chat test with the fake model server the chat
tests already use. After each batch: a real-model run on the user's Glimmer server (:8001; check `/slots` is idle
first) that uses the batch's features.

## Not doing
Copying Claude Code code; loading the work folder's skills or memory; MCP resources/prompts (tools only); an LLM
classifier for permissions; parallel sub-agents.

## Builder's calls (made while writing this; the user can overrule)
- `/ctf` inside the chat gets the chat's tools (`load` included); only one-shot `osm -dir/-url` keeps the trained
  tool list.
- One permission point: every tool call goes through the tools package's ask, which knows each tool's read-only
  class. `load`, `tasks`, `remember`, `job_check` and `job_stop` never ask (they touch nothing outside osm).
- Hooks see every tool call but `load`.
- Writeup evidence is capped at ~8,000 chars, newest calls kept first.
- The first job's automatic checkpoint is skipped, with a note, when the folder is over the cap.
- MCP scope check: URLs in the arguments only. `shortcut:` a bare host field (`"host": "10.0.0.5"`) isn't
  checked; upgrade by checking string fields named host/target/domain if a server needs it.
- Edit/write in `/mode auto` ask (they change files), like a shell command that isn't on the read-only list.

## Left to the builder
Exact help wording and examples; the `load` description's final wording (kept short); output formats of `/jobs`,
`/context`, `/mcp`.
