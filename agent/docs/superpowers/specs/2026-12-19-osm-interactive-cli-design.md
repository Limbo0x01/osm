# osm interactive CLI — design (2026-12-19)

## Intent
Typing `osm` with no arguments opens an interactive agent in the terminal, like opencode or Claude Code: chat
with the OSM agent, which works with its tools on the challenge in the current folder, and configure it with
slash commands, above all `/models` to pick a model from a list. The user wants to use their own agent day to day
(and on video), switching between local llama-servers and hosted APIs as they do in opencode.

## Goals
- `osm` (no `-dir/-url/-task/-resume`) opens the chat; every existing flag keeps today's one-shot behavior
  (scripts, the eval shim) unchanged.
- **Zero tokens until a job runs.** Opening osm, slash commands and `/models` send nothing to the model. No
  system prompt, nothing preloaded. A job sends the conversation + the 2 tool schemas (first job ≈ 400 tokens).
- `/models`: a list under the prompt, grouped by provider, type to filter, arrows + Enter to pick, Esc to cancel.
  The choice is saved.
- Jobs keep every guarantee of the engine: jail, scope check, evidence gate, audit log, kill switch, caps.

## Non-goals (v1)
Full-screen mode, mouse, markdown rendering, streaming tokens, a sessions browser/resume inside the chat (the
one-shot `-resume` stays), general coding tools beyond `run_shell`/`http_request`, MCP, Windows/macOS,
importing opencode's config, input history across restarts.

## Anti-goals (a failure even if it works)
- Any model call or token spent before the user starts a job.
- A third-party dependency (go.mod stays stdlib-only; the terminal UI is built in-house).
- The model's commands being able to read an API key.
- Untrusted model/tool text driving the terminal (escape sequences).
- Breaking one-shot mode or its JSON result line / exit codes.

## Constraints
Go, standard library only, Linux only (raw mode via `syscall` termios ioctls; the bwrap jail already makes osm
Linux-only). Keys live only in `~/.osm` (hidden inside the jail) or in environment variables.

## Approaches
| | Inline, like Claude Code (**picked**) | Full-screen, like opencode |
|---|---|---|
| Looks | output scrolls in the normal terminal; only the input line, a hint line and pop-up lists are redrawn | takes the whole window, fixed header/status, own scrolling |
| Cost | ~500 lines of terminal code | ~3× that: own scroll buffer, wrapping, resize, copy |
| Terminal features | native scrollback, mouse selection, copy-paste keep working | must be rebuilt |

UI library: in-house on the standard library (**picked by the user**) vs. Bubble Tea (declined: a dependency;
the user wants everything in Go we own).
Why inline: fast, small, and nothing the user relies on in a terminal stops working.

## What the user sees
```
$ osm
OSM · qwen4/qwen4-35b-a3b · ~/chal/xor · /help for commands
> solve the challenge in this folder
▸ run_shell  ls -la; cat enc.hex
  3a2f1c...
  … (12 more lines)
▸ run_shell  python3 -c "…"
  OSM{8f80c368c4c13d0e}
The flag is OSM{8f80c368c4c13d0e}.
✓ OSM{8f80c368c4c13d0e} verified (proof e3)
> _
  qwen4/qwen4-35b-a3b · ~/chal/xor · ctx 3%
```
While a job runs, the bottom line is a status line instead: `⠹ working · step 3 · 41s · Ctrl-C stops`.

`/models`:
```
> /models
  filter: qw_
  qwen4 (http://127.0.0.1:8090/v1)
  › qwen4-35b-a3b        Qwen4-35B-A3B · 32k
  local (http://127.0.0.1:8080/v1) — offline
  openai
    gpt-…                (from the server's model list)
```
Typing `/` at an empty prompt shows the same kind of list with the commands, filtered as you type.

## Behavior
### Startup
Read `~/.osm/config.json` (create nothing yet), print the one banner line, show the prompt. If stdin is not a
terminal, print a usage error (exit 2). No network, no files written.

### Config (`~/.osm/config.json`, mode 0600, written atomically)
Shape follows opencode's provider block so the user can copy theirs:
```json
{
  "model": "qwen4/qwen4-35b-a3b",
  "scope": "127.0.0.0/8,::1,localhost",
  "provider": {
    "qwen4": { "name": "Qwen4 llama.cpp", "baseURL": "http://127.0.0.1:8090/v1", "apiKey": "",
               "models": { "qwen4-35b-a3b": { "name": "Qwen4-35B-A3B", "context": 32768 } } },
    "openai": { "baseURL": "https://api.openai.com/v1", "apiKey": "{env:OPENAI_API_KEY}" }
  }
}
```
- No file: one built-in provider `local` = `http://127.0.0.1:8090/v1`, no key, no listed models.
- `apiKey`: literal, `{env:NAME}`, or empty (local). (One-shot mode keeps reading `$OSM_API_KEY`; in the chat
  write `"{env:OSM_API_KEY}"` to use it.)
- No `"model"` yet: jobs go to `local` with an empty model name (llama-server serves whatever it loaded).
- `context` defaults to 16384 when not given (drives compaction; set it to the server's `-c`).
- A provider with a non-empty key is a "hosted" client (portable fields only, as today's `model.Client`).

### `/models`
For each provider, in parallel with a 2 s timeout: `GET {baseURL}/models` (Bearer key if any). Entries = the
configured models ∪ the server's list, deduped by id; a provider that doesn't answer shows "offline" with its
configured models still selectable. Enter saves `"model": "<provider>/<id>"` to the config and prints one line
`model: …`. Costs no tokens.

### `/connect`
Asks, one line each: provider name, base URL, API key (typed hidden, may be empty, may be `{env:NAME}`).
Saves the provider to the config, then opens `/models`. The key is never echoed, kept in history, or logged.

### A job (any non-command line)
- The jail's writable folder is the current directory. If that is `/` or `$HOME`, jobs use the session's
  scratch folder `<run>/work` instead (shown in the hint line), as one-shot web tasks do today.
- The run folder `~/.osm/runs/<time>/` (state.json + audit.jsonl) is created at the **first job** of a
  conversation, not at startup.
- The message is sent verbatim, appended to the conversation (which persists across jobs until `/new`).
- The jail shares the network once the conversation has contained an http(s) URL that passes the scope
  (sticky until `/new`); otherwise no network, as for folder challenges.
- The engine runs steps until the model answers without tool calls, or the step limit (`/steps`, default 10),
  a cap, Ctrl-C or the kill switch stops it. Same push-back on unverified flags (max 2) as today.
- Every flag in the answer goes through the gate (exclude = this message's text, `named` = false) and shows
  as `✓ FLAG verified (proof eN)` or `✗ FLAG not verified: <reason>`. Verdicts go to state + audit.
- Supervisor state (caps of 60 tool calls / 100k tokens, repeat and no-progress detection) resets **per job**.
- If the model server fails (offline, 401, …), the job ends with one red line holding the error; the
  conversation is kept so the user can `/models` and retry.
- Keys are still read while a job runs (so Ctrl-C works); other typing during a job is ignored.
- Compaction as today, with the current message as the "task" heading the summary.

### `/ctf [URL] [description…]`
Starts a fresh conversation whose first message is the trained task wording (folder form over the current
folder, or web form when a URL is given), exactly as one-shot `-dir`/`-url` build it — the 1.7B does much
better with the wording it was trained on. Without a URL in `/` or `$HOME` it refuses with "cd into the
challenge folder first".

### Other commands
`/new` (fresh conversation; next job makes a new run folder), `/think [on|off]` (local servers), `/steps [N]`,
`/scope [targets]` (show/set, saved), `/help`, `/exit`.

### Keys
Enter submits; Left/Right, Home/End, Ctrl-A/E, Backspace/Delete, Ctrl-U (clear), Ctrl-W (word), Up/Down
(this session's history). Bracketed paste: a pasted multi-line text stays in the input (newlines shown as `↵`,
sent as real newlines). Ctrl-C: during a job stops it (conversation kept); with text clears the line; on an
empty line twice exits. Ctrl-D on an empty line exits. Window resize re-reads the width; an input longer than the
width scrolls sideways. `NO_COLOR` disables colors. The terminal mode is always restored on exit, panic,
SIGTERM and SIGHUP.

### Output rules
- Everything the model or a tool produced is sanitized before printing (control characters → `?`), as the
  engine's log does today.
- Tool calls: one line `▸ tool  input` + up to 5 lines of output, then `… (N more lines)`; full output stays in
  state.json/audit.
- Thinking text is not shown.
- Output lines are printed above the status/hint line (clear it, print, redraw).

## Shape of the code (builder may adjust)
- `internal/term` — raw mode (termios), key decoding, the line editor, the list picker, the output writer.
  Pure logic (decoder, editor buffer, filter) is unit-tested without a TTY.
- `internal/config` — load/save, key resolution, model discovery.
- `cmd/osm/chat.go` — the session: commands, job wiring, rendering events. Runs on an `io.Reader`/`io.Writer`
  pair so tests drive it with scripted keystrokes and a fake model; raw mode is set up only in `main`.
- `internal/loop` — split today's attempt into a reusable `Turn(ctx, msgs)` (one-shot `attempt` and chat both
  use it), and give progress output a kind (`step`, `tool`, `answer`, `verdict`, `note`) so the chat can style
  it; one-shot keeps printing today's text lines.
- `internal/supervisor` — a per-job cap reset.

## Verification
Unit tests for decoder/editor/picker/config/discovery and the loop split (all existing tests stay green);
a session test with scripted keys + fake model (job → ✓ verdict; `/models` switch; no request reaches the model
before the first job); a live run in a pseudo-terminal against a real llama-server: open, `/models`, pick,
solve a generated challenge, quit — and confirm zero model requests before the first job from the server log.

## Calls made while checking the design (no user input needed)
Per-job supervisor reset (simpler than conversation-wide repeat tracking); no `$OSM_API_KEY` fallback in the
chat (use `{env:…}`); empty model name when none is picked; server errors end the job, not the session; `/ctf`
refuses in `/`/`$HOME`; typing during a job is ignored except Ctrl-C; terminal restored on every exit path.

## Left to the builder
Exact colors and glyphs, picker height, spinner, key-decoding table details, file split inside packages.
