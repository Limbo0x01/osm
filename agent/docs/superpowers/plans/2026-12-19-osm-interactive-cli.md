# osm interactive CLI Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `osm` with no arguments opens an inline chat (Claude-Code style) that runs the existing engine per message, with `/models` and other slash commands, sending nothing to the model until a job runs.

**Architecture:** A leaf package `internal/term` (raw mode, key decoder, line editor, list picker, inline screen) and `internal/config` (opencode-shaped providers, model discovery) feed `cmd/osm/chat.go`, which drives `loop.Engine.Turn` per message. The loop's progress output becomes typed events so the chat can style it and one-shot keeps its text lines.

**Tech Stack:** Go 1.22, standard library only, Linux (`syscall` termios ioctls).

**Spec:** `docs/superpowers/specs/2026-12-19-osm-interactive-cli-design.md`

## Global Constraints
- go.mod keeps zero `require` lines (standard library only). Linux only.
- No request reaches the model before the user's first job; `/models` only does `GET {baseURL}/models`.
- Config `~/.osm/config.json`, mode 0600, written atomically (tmp + rename), dir 0700. Never overwrite a config that failed to parse.
- One-shot mode (`-dir/-url/-task/-resume`) unchanged: same stderr lines, JSON result line, exit codes 0/1/2.
- Everything a model or tool produced is passed through `term.Clean` before it reaches the terminal.
- Defaults: step limit 10 per job; caps 60 tool calls / 100000 tokens per job; model context 16384 when unset; discovery timeout 2 s; tool output preview 5 lines.
- Commits: on branch `osm-interactive-cli`, one per task, message ends with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Review Focus
1. Ctrl-C between two tool calls of one model turn: the next job must not fail with "tool_call_id not answered" (hosted APIs return 400). Every call gets a tool message (`(not run: stopped)`). → test in Task 1.
2. A config file that is not valid JSON (hand-edited, jsonc comments pasted from opencode): osm must say which file and why, and must never save over it. → test in Task 2.
3. `{env:NAME}` key with NAME unset: a clear "provider X: $NAME is not set" before any request, not a bare 401. → test in Task 2.
4. A provider that accepts the TCP connection but never answers `/models`: the picker must still open after ~2 s with that provider marked offline. → test in Task 2.
5. A multi-line paste split across several reads: stays one input, never submits line by line. → test in Task 3.

---

### Task 1: Loop turns, typed events, gate, per-job supervisor reset

**Files:**
- Modify: `internal/loop/loop.go`, `internal/loop/loop_test.go`, `internal/supervisor/supervisor.go`, `internal/supervisor/supervisor_test.go`, `cmd/osm/main.go` (one line: `Log: loop.Text(os.Stderr)`)
- Create: `internal/term/clean.go`, `internal/term/clean_test.go`

**Interfaces:**
- Produces:
  - `term.Clean(s string) string` — control characters except `\n`, `\t` (incl. C1 0x80–0x9f) become `?` (moved from `loop.say`).
  - `type loop.Event struct { Kind string; Step, Prompt, Gen int; Tool, Args, Out, Text string; Verdict evidence.Verdict }` with Kind ∈ `step|tool|answer|verdict|note`.
  - `loop.Config.Log func(Event)` (replaces the `io.Writer`; nil = quiet).
  - `loop.Text(w io.Writer) func(Event)` — renders today's exact lines, cleaned: `[step %d] %d+%d tokens`, `[%s] %s\n  -> %.300s`, `[answer] %s`, `[gate] accepted %s (proof %s)`, `[gate] rejected %s: %s`; notes print `Text` as given (they keep their `[agent] …` / `[verifier] …` prefix).
  - `func (e *Engine) Turn(ctx context.Context, msgs []model.Msg) (out []model.Msg, answer, stop string, err error)` — today's attempt loop body; compaction still heads the summary with `e.State.Task`.
  - `func (e *Engine) Gate(answer, exclude string) bool` — records every verdict (state + audit + `verdict` event), true if one passed. `Run` uses it.
  - `func (s *Supervisor) NewJob()` — `NewAttempt()` plus calls = tokens = 0.

- [ ] **Step 1: Write failing tests**
  - `TestCleanNeutralizesControls`: `term.Clean("a\x1b]52;c;x\x07b\n\tc\u0085")` == `"a?]52;c;x?b\n\tc?"`.
  - loop rig: `Log: Text(&r.log)`; all existing loop tests unchanged otherwise.
  - `TestTurnContinuesTheConversation`: fake replies `["ls" tool call, "first answer", "second answer"]`; `out, a, _, _ := Turn(ctx, [{user,"q1"}])`; then `Turn(ctx, append(out, {user,"q2"}))`; second request's messages = q1, assistant(tool call), tool, assistant("first answer"), q2; answers `"first answer"`, `"second answer"`.
  - `TestStopBetweenCallsAnswersEveryCall`: one reply with 2 tool calls; kill file created by the first call's command (`touch KILL`); `out` ends with 2 tool messages, the second `"(not run: stopped)"`; stop == `"killed"`.
  - `TestEventsAreTyped`: collect events; kinds include `step`, `tool` (Tool `run_shell`, Args JSON, Out = what the model saw), `answer`, `verdict` (OK true, ExecID `e1`).
  - `TestNewJobResetsCaps`: MaxCalls 1; one Before() call → Stop() != ""; NewJob() → Stop() == "".
- [ ] **Step 2: Run** `go test ./internal/...` — Expected: FAIL (undefined `term.Clean`, `Text`, `Turn`, `NewJob`).
- [ ] **Step 3: Implement** the interfaces above. `attempt` = build `[task(+summary)]` then `Turn`; `Run` = attempts + `Gate(answer, st.Task)`. When the kill switch/ctx stops the loop between calls, append `{Role:"tool", Content:"(not run: stopped)", ToolCallID:id}` for every remaining call before returning.
- [ ] **Step 4: Run** `go vet ./... && go test ./...` — Expected: all ok.
- [ ] **Step 5: Commit** `git add internal cmd && git commit -m "loop: reusable Turn, typed events, Gate; supervisor NewJob"`

### Task 2: Config and model discovery

**Files:**
- Create: `internal/config/config.go`, `internal/config/config_test.go`

**Interfaces:**
- Produces (opencode's provider shape, so their blocks paste in):
  ```go
  type Limit struct { Context int `json:"context,omitempty"` }
  type Model struct { Name string `json:"name,omitempty"`; Limit Limit `json:"limit,omitempty"` }
  type Options struct { BaseURL string `json:"baseURL"`; APIKey string `json:"apiKey,omitempty"` }
  type Provider struct { Name string `json:"name,omitempty"`; Options Options `json:"options"`; Models map[string]Model `json:"models,omitempty"` }
  type Config struct { Model string `json:"model,omitempty"`; Scope string `json:"scope,omitempty"`; Provider map[string]Provider `json:"provider,omitempty"` }
  func Load(path string) (*Config, error)        // missing file → Default(); bad JSON → error naming path
  func Default() *Config                          // provider "local" = http://127.0.0.1:8090/v1, Scope "127.0.0.0/8,::1,localhost"
  func (c *Config) Save(path string) error        // atomic, 0600, MkdirAll(dir, 0700)
  func (p Provider) Key() (string, error)         // "{env:NAME}" → $NAME, error "$NAME is not set"; literal as is
  func (c *Config) Current() (prov, id string, p Provider, ctx int, err error) // "prov/id"; "" → "local", id ""; unknown provider → error; ctx = Limit.Context or 16384
  type Entry struct { Provider, ID, Name string; Context int; Offline bool }
  func Discover(ctx context.Context, c *Config, hc *http.Client) []Entry // parallel, 2 s per provider, configured ∪ served, deduped, sorted by provider then id; unreachable provider: its configured models with Offline true (or one Entry{Provider, Offline:true} if none)
  ```
- Consumes: nothing.

- [ ] **Step 1: Write failing tests**
  - `TestMissingFileIsDefault`: Load(nonexistent) → `Provider["local"].Options.BaseURL == "http://127.0.0.1:8090/v1"`, no file created.
  - `TestSaveIsPrivateAndRoundTrips`: Save → mode 0600; Load back equal (incl. `Limit.Context`).
  - `TestBadJSONIsAnErrorNamingTheFile` (Review Focus 2): file `{"model": "x", // c}` → err contains the path.
  - `TestEnvKey` (Review Focus 3): `{env:OSM_TEST_KEY}` with var set → value; unset → err `"$OSM_TEST_KEY is not set"`.
  - `TestCurrent`: `"qwen4/qwen4-35b-a3b"` with Limit 32768 → ("qwen4","qwen4-35b-a3b",…,32768); `""` → ("local","",…,16384); `"nope/x"` → error.
  - `TestDiscoverMergesAndMarksOffline` (Review Focus 4): provider A = httptest returning `{"data":[{"id":"m1"},{"id":"m2"}]}` and checking `Authorization: Bearer k`; A also configures `m1` (Name "M one"); provider B = server that sleeps 5 s; result within 3 s: A/m1 (Name "M one"), A/m2, B offline.
- [ ] **Step 2: Run** `go test ./internal/config` — Expected: FAIL (package doesn't exist).
- [ ] **Step 3: Implement** with `encoding/json`, `net/http`, goroutines + `sync.WaitGroup`; per-provider `context.WithTimeout(ctx, 2*time.Second)`.
- [ ] **Step 4: Run** `go test ./internal/config` — Expected: ok.
- [ ] **Step 5: Commit** `git add internal/config && git commit -m "config: opencode-shaped providers, private save, model discovery"`

### Task 3: Terminal toolkit

**Files:**
- Create: `internal/term/tty.go`, `internal/term/keys.go`, `internal/term/line.go`, `internal/term/list.go`, `internal/term/screen.go`, with `_test.go` for keys, line, list, screen.

**Interfaces:**
- Produces:
  ```go
  func IsTerminal(fd int) bool
  func MakeRaw(fd int) (restore func(), err error) // input raw (no ICANON/ECHO/ISIG/IXON/ICRNL), output processing (OPOST|ONLCR) kept
  func Width(fd int) int                           // TIOCGWINSZ, 80 on error
  type Code int; const (Rune Code = iota; Enter; Backspace; Delete; Left; Right; Up; Down; Home; End; Tab; Esc; CtrlA; CtrlC; CtrlD; CtrlE; CtrlU; CtrlW; Paste)
  type Key struct { Code Code; Rune rune; Text string } // Text: pasted text for Paste
  type Decoder struct{ /* paste state across Feed calls */ }
  func (d *Decoder) Feed(chunk []byte) []Key   // a chunk that is exactly "\x1b" is Esc
  type Line struct { Prompt string; Mask bool; History []string }
  func (l *Line) Handle(k Key) (submit bool)   // Enter submits (and appends to History unless Mask)
  func (l *Line) Text() string; func (l *Line) Set(s string)
  func (l *Line) View(width int) (s string, cursor int) // prompt + text, "\n" shown as "↵", Mask shows "•", scrolled so the cursor fits in width-1
  type Item struct { Group, Label, Detail, Value string; Off bool }
  type List struct { Title string; Items []Item; Filter Line }
  func (l *List) Handle(k Key) (done bool, pick *Item) // Up/Down move, Enter picks (not an Off item), Esc → done, nil; other keys edit Filter
  func (l *List) Lines(width, rows int) []string        // title+filter line, group headers, "› " on the selection; case-insensitive substring filter on Group+Label
  type Screen struct { /* io.Writer, color, mutex, current bottom block */ }
  func NewScreen(w io.Writer, color bool) *Screen
  func (s *Screen) Print(lines ...string)              // clear block ("\r\x1b[J"), print lines + "\n", redraw block
  func (s *Screen) Bottom(lines []string, col int)      // replace block; cursor on block line 0 at col
  func (s *Screen) Style(st Style, untrusted string) string // Clean + color when enabled; Style = Dim|Bold|Green|Red|Cyan
  ```
- Consumes: `term.Clean` (Task 1).

- [ ] **Step 1: Write failing tests**
  - `TestDecoderKeys`: `"ab"`→2 Runes; `"é"`→Rune 'é'; `"\r"` Enter; `"\x7f"` Backspace; `"\x1b[A\x1b[B\x1b[C\x1b[D"` Up Down Right Left; `"\x1b[H" "\x1b[F" "\x1b[1~" "\x1b[4~" "\x1bOH"` Home/End; `"\x1b[3~"` Delete; `"\x01\x03\x04\x05\x15\x17\t"` CtrlA CtrlC CtrlD CtrlE CtrlU CtrlW Tab; `"\x1b"` Esc.
  - `TestPasteAcrossChunks` (Review Focus 5): Feed `"\x1b[200~line1\r\nli"`, Feed `"ne2\x1b[2"`, Feed `"01~x"` → `[Paste "line1\nline2", Rune 'x']` (CR LF/CR → LF).
  - `TestLineEditing`: type "helo", Left, "l" → "hello"; CtrlA, Delete → "ello"; CtrlE, CtrlW → ""; Paste "a\nb" → View shows "a↵b", Text "a\nb"; Enter submits; Up recalls it; Mask: View shows "•••" for "abc".
  - `TestLineViewScrolls`: 100-char text, width 20 → len(View) ≤ 19 runes and cursor < 19.
  - `TestListFilterAndPick`: items qwen4/qwen4-35b, local/turbo(Off), openai/gpt-x; type "gp" → visible only gpt-x; Enter → pick Value of gpt-x; Off item can't be picked; Esc → done, nil.
  - `TestScreenPrintKeepsBlockBelow`: Bottom([">"],1); Print("hi") → buffer == `"\r\x1b[J>\r\x1b[2C"`-style prefix then `"\r\x1b[Jhi\n>"`…; assert order: clear, "hi\n", block text, cursor move; Style with color=false returns cleaned text only; with untrusted "\x1b[2J" no raw ESC appears.
- [ ] **Step 2: Run** `go test ./internal/term` — Expected: FAIL (undefined).
- [ ] **Step 3: Implement** (termios via `syscall.Syscall(SYS_IOCTL, fd, TCGETS/TCSETS, &termios)`; block redraw by relative moves only: block lines joined with `\r\n`, then `\x1b[{n}A` back to line 0 and `\r\x1b[{col}C`).
- [ ] **Step 4: Run** `go test ./internal/term && go vet ./...` — Expected: ok.
- [ ] **Step 5: Commit** `git add internal/term && git commit -m "term: raw mode, key decoder, line editor, picker, inline screen"`

### Task 4: The chat session

**Files:**
- Create: `cmd/osm/chat.go`, `cmd/osm/chat_test.go`

**Interfaces:**
- Consumes: Task 1 (`Turn`, `Gate`, `Event`, `NewJob`), Task 2 (`Load/Save/Current/Discover/Key`), Task 3 (all), existing `folderTask`, `webTask`, `tools`, `blackboard`, `audit`, `scope`.
- Produces:
  ```go
  type chatOpts struct { Home, Cwd, CfgPath, Kill, JailHome string; Timeout time.Duration; Width func() int; Color bool }
  func runChat(in io.Reader, out io.Writer, o chatOpts) int // returns 0 on /exit, Ctrl-D, double Ctrl-C
  ```
- Behavior (spec §Behavior, decided here):
  - Banner `OSM · <prov/id> · <dir> · /help for commands`; block = input line + hint `<prov/id> · <dir> · ctx N%` (N from last step event's Prompt+Gen over context).
  - Job: lazily make run dir `<Home>/.osm/runs/<20060102-150405>`, work dir = Cwd unless Cwd is `/`, Home, or contains the run dir → `<run>/work`; blackboard/audit/tools/supervisor as one-shot builds them (Hide `~/.osm`, `~/.osm_agent_flags.json`); per job: `st.Task = msg`, `Sup.NewJob()`, model client and `e.Cfg.Ctx` from `Current()` (+ `Key()`; error → red line, no request), `Box.Net` sticky once any message had an `http(s)://` URL passing scope; audit `start {task}` … `end {stop}`; run `Turn` in a goroutine, Ctrl-C cancels its ctx; then `Gate(answer, msg)`.
  - Events: `tool` → `▸ <tool>  <command | METHOD URL | args>` + ≤5 dim output lines + `… (N more lines)`; `answer` → text; `verdict` → green `✓ X verified (proof eN)` / red `✗ X not verified: reason`; `note` → dim; status line `<spinner> working · step N · Ns · Ctrl-C stops` (100 ms ticker).
  - Commands: `/models` (List from `Discover`, Enter saves `prov/id`, prints `model: prov/id`), `/connect` (name, base URL, hidden key → Save → `/models`), `/new`, `/ctf [URL] [desc]` (fresh conversation; first message `webTask(url, desc, "")` or `folderTask(dir, desc, "misc", "")`; refuses in `/`/Home without URL: `cd into the challenge folder first`), `/think [on|off]`, `/steps [N]`, `/scope [targets]` (validated with `scope.Parse`, saved), `/help`, `/exit`. Typing `/…` (no space yet) shows matching commands under the input; Up/Down select, Tab/Enter take the selection.
  - Config load error → print it, return 2 (never save).
- [ ] **Step 1: Write failing tests** (scripted keys through an `io.Pipe`, fake model = loop test's scripted httptest server pattern, `t.TempDir()` home/cwd with `cipher.txt`; skip if `!tools.JailWorks()`):
  - `TestNoModelRequestBeforeFirstJob`: open, type `/help\r`, `/think off\r`, then `/exit\r` → fake server got 0 requests; no `runs` dir created.
  - `TestJobSolvesAndShowsVerdict`: config pointing `local` at the fake; type `decode cipher.txt\r` (fake: tool call `base64 -d cipher.txt`, then answer with the flag) → output contains `▸ run_shell  base64 -d cipher.txt` and `✓ OSM{in_the_box} verified (proof e1)`; a `runs/*/audit.jsonl` exists.
  - `TestModelsPickerSavesChoice`: fake `/v1/models` returns `m1`,`m2`; type `/models\r`, `m2`, Enter, `/exit\r` → config file `"model": "local/m2"`, mode 0600, and output contains `model: local/m2`.
  - `TestConnectKeepsTheKeyHidden`: type `/connect\r`, `lab\r`, `http://127.0.0.1:1/v1\r`, `sekret\r`, Esc (closes the picker), `/exit\r` → config has provider `lab` with apiKey `sekret`; output never contains `sekret`.
  - `TestBadConfigRefusesAndKeepsFile`: config file `{bad` → returns 2, file unchanged.
  - `TestOutputIsCleaned`: fake answer contains `\x1b]52;c;aGk=\x07` → no ESC `]` sequence from it in output.
- [ ] **Step 2: Run** `go test ./cmd/osm -run 'NoModel|JobSolves|ModelsPicker|ConnectKeeps|BadConfig|OutputIsCleaned'` — Expected: FAIL (undefined `runChat`).
- [ ] **Step 3: Implement** `runChat` and helpers in `chat.go`.
- [ ] **Step 4: Run** `go test ./... && go vet ./...` — Expected: all ok.
- [ ] **Step 5: Commit** `git add cmd/osm && git commit -m "osm: interactive chat session with /models and slash commands"`

### Task 5: Entry point, terminal lifecycle, live check, docs

**Files:**
- Modify: `cmd/osm/main.go`, `PLAN_CTF.md` (status section), `agent/.gitignore` unchanged
- Live check script lives in the session scratchpad (not committed).

**Interfaces:**
- Consumes: `runChat`, `term.IsTerminal/MakeRaw/Width`.
- [ ] **Step 1:** In `run()`, when none of `-dir/-url/-task/-resume` is given: if `!term.IsTerminal(0)` → `osm: the chat needs a terminal; give -dir or -url to run one challenge` exit 2; else `MakeRaw(0)`, write `\x1b[?2004h` (bracketed paste on), and restore (+ `\x1b[?2004l`, show cursor) on every exit path: deferred, on panic (recover → restore → re-panic), on SIGTERM/SIGHUP (signal.Notify → restore → exit 2). Pass `-kill`, `-home`, `-timeout` into `chatOpts`.
- [ ] **Step 2: Run** `go vet ./... && go test ./... && go build -o osm ./cmd/osm && ./osm </dev/null; echo $?` — Expected: tests ok; message about needing a terminal; `2`.
- [ ] **Step 3: Live check** in a pseudo-terminal (python `pty`) against a real llama-server (systemd-run unit, MemoryMax): open osm, wait 3 s, `/models`, pick the server's model, `/exit`… then a second session: job on a generated `ctf/challenges.py` challenge → `✓ … verified`; check the llama-server log shows no `/chat/completions` request before the job; terminal state restored (`stty -a` sane afterwards). Stop the server.
- [ ] **Step 4:** Update `PLAN_CTF.md` status table (chat row) and run line (`osm` opens the chat).
- [ ] **Step 5: Commit** `git add cmd/osm/main.go PLAN_CTF.md && git commit -m "osm: open the chat when run with no task; restore the terminal on every exit"`
