# Chat Features for Bug Bounty and Pentest: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give the `osm` chat file tools, a task list, playbooks, memory, writeups, plan mode, background jobs, checkpoints, hooks, an MCP client and `/context`. The model loads the work tools on demand. Every command's help shows a real example.

**Architecture:** The trained run_shell/http_request stay as they are. The chat adds one `load` tool, which puts a group's schemas into the conversation. Work tools live in `internal/tools`. Engine state (the task list) lives in `internal/loop` and `internal/blackboard`. User commands live in `cmd/osm`. Two new packages are added: `internal/hooks` and `internal/mcp`. One-shot `osm -dir/-url` gets nothing new: `Tools.Extra == nil` there.

**Tech Stack:** Go 1.22.2, stdlib only, bubblewrap jail, in-house TUI (`internal/term`).

**Spec:** `docs/superpowers/specs/2026-12-20-agent-features-design.md`. Executors read both documents.

## Global Constraints

- Go stdlib only: no go.mod dependency. The go directive is 1.22.2, so there is no `strings.Lines`, no `SplitSeq` and no range-over-func.
- Linux only. A test that needs the jail starts with `if !tools.JailWorks() { t.Skip("bubblewrap not usable here") }`.
- Zero tokens before a job. Nothing is added to the prompt until the model asks for it, except the one `load` schema in chat jobs.
- One-shot keeps the trained wording: `tools.Schemas` and `TestSchemasAreTheTrainedOnes` stay unchanged, and `Tools.Schema()` with `Extra == nil` returns the same bytes as today.
- No refusals are added to any prompt. The jail, the scope check and `/mode` are the safety.
- The evidence gate, scope checks and argument validation are never weakened.
- Text the model reads (schemas, tool results) stays terse: one short sentence per description.
- Run all commands from `agent/`. The module is `osm`.
- Every task ends green: `gofmt -l .` lists none of the files you touched, and `go vet ./... && go test ./... -count=1` passes.
- Commit per task with the repo's last identity and without touching git config: `git -c user.name="$(git log -1 --format=%an)" -c user.email="$(git log -1 --format=%ae)" commit -m "<msg>" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>" -- <paths>`.
- Claude Code supplies ideas only. Never copy or translate code from it or from any leak of it.
- Real-model checks run against the user's Glimmer server at `127.0.0.1:8001`, model `muse-glimmer-1.5`:
  - Never start or stop it. Before sending anything, `curl -s 127.0.0.1:8001/slots` must show no slot with `"is_processing": true`.
  - It runs llama-server `--tools`, so osm refuses URL jobs there: use file jobs only.
  - Drive osm in a python `pty` with a scratch HOME whose `.osm/config.json` holds only `{"provider":{"local-8001":{"options":{"baseURL":"http://127.0.0.1:8001/v1"}}},"model":"local-8001/muse-glimmer-1.5"}`. Never copy `~/.osm/config.json`: it holds API keys.

## Review Focus

1. **Huge files and long lines.** A 1 GB log, a minified JS bundle on one line, or a binary in `read`/`grep` keeps memory bounded: lines are cut at 2,000 chars, binaries are named, and no "token too long" error appears. Task 2 adds `TestReadCutsLongLinesAndBinary`.
2. **MCP tool names hosted APIs refuse** (over 64 chars, or chars outside `[A-Za-z0-9_-]`). They are skipped and named in the load result, so one bad name never fails every request. Task 15 adds `TestMCPSkipsNamesAPIsRefuse`.
3. **An MCP server that won't start, logs to stdout, or hangs.** The load result names the server and its error within the connect timeout, non-JSON stdout lines are skipped, and Esc stops a call. Task 14 adds `TestStdioSkipsLogLines`, `TestConnectFailsWithTheServersError` and `TestCallStopsOnCancel`.
4. **A resumed conversation that loads something gone** (a deleted playbook, a removed server, an unknown name). Restore skips it and the job runs. Task 5 adds `TestRestoreSkipsWhatIsGone`.
5. **Plan mode inside a delegate.** The helper shares the parent's `*tools.Tools`, so its writes are refused too. Task 10 adds `TestPlanModeHoldsInTheHelper`.

---

## Batch 1: deferred tools, files, tasks, /context, help

### Task 1: Help with examples

**Files:** Modify `cmd/osm/chat.go` (`commands`, new `examples`, `/help`). Test `cmd/osm/chat_test.go`.

**Interfaces:** Produces `var examples = map[string]string{}`, keyed by command label. A later task that adds a command adds its `commands` item and its `examples` entry. The test below enforces this.

- [ ] **Step 1: Write the failing test**

```go
func TestHelpShowsAnExampleForEveryCommand(t *testing.T) {
	r := newChat(t, "")
	r.start()
	r.typeKeys("/help\r")
	r.waitFor(t, "!cmd")
	r.typeKeys("/help mode\r")
	r.waitFor(t, "> /help mode")
	time.Sleep(200 * time.Millisecond)
	r.exit(t)
	out := r.out.String()
	for _, it := range commands {
		if ex := examples[it.Label]; ex == "" || !strings.Contains(out, ex) || len(ex) > 80 {
			t.Errorf("%s: example %q missing from /help or over 80 chars", it.Label, ex)
		}
	}
	if strings.Count(out, examples["/mode"]) != 2 || strings.Count(out, examples["/models"]) != 1 {
		t.Fatalf("/help mode should print only /mode:\n%s", out)
	}
}
```

- [ ] **Step 2:** Run `go test ./cmd/osm -run TestHelpShowsAnExample -count=1`. Expected: FAIL (`undefined: examples`).
- [ ] **Step 3: Implement**
  - `/help` prints, for each command, the current `"  %-9s %s"` line, then a dim line `"            " + example`.
  - `/help <name>`, with or without the leading `/`, prints just that command's two lines. An unknown name prints `unknown command`.
  - Add one dim line to the footer for the helper the agent already has:
    `the agent can hand a sub-task to a helper with its own context, e.g. "have a helper enumerate the subdomains"`.
  - Each example is `e.g. …`, at most 80 chars. Use these:

| Command | Example |
|---|---|
| /models | `e.g. a hard target needs a bigger model: /models, pick it, Enter` |
| /connect | `e.g. /connect openrouter, paste the key, then pick a model` |
| /new | `e.g. done with one program, starting the next: /new` |
| /resume | `e.g. continue yesterday's recon on the same program: /resume` |
| /compact | `e.g. the context is nearly full after long scans: /compact, then go on` |
| /ctf | `e.g. /ctf http://127.0.0.1:8080 login page, flag in the admin panel` |
| /think | `e.g. a quick question that needs no reasoning: /think off` |
| /steps | `e.g. a long recon that stops too early: /steps 30` |
| /scope | `e.g. /scope 10.10.11.0/24,app.example.com before testing that program` |
| /mode | `e.g. /mode auto on a live target: reads run, changes ask first` |
| /help | `e.g. /help plan shows one command` |
| /exit | `e.g. /exit or Ctrl-D; the conversation stays for /resume` |

- [ ] **Step 4:** Run the test. Expected: PASS. Then run the full suite.
- [ ] **Step 5:** Commit `osm chat: /help shows a real example for every command`.

### Task 2: File tools in Go (no model wiring yet)

**Files:**
- Create `internal/tools/files.go` and `internal/tools/files_test.go`.
- Modify `internal/tools/tools.go`.
- Modify `cmd/osm/chat.go`: `allow` uses `Tools.ReadOnly`; delete `readOnly` and `readOnlyCmds`.
- Move `TestReadOnlyCommands` from `cmd/osm/chat_test.go` into `internal/tools/files_test.go` as `TestReadOnly`.

**Interfaces (produces):**
- `func (b Box) Limit(s string, lost int) string`: the MaxOut cap with today's note (`N more chars truncated; all of it: PATH`). `Box.Run` uses it, and its output is unchanged.
- `func (t *Tools) allowed(ctx context.Context, name, in string) (Result, bool)`: calls `Ask`. When the answer is no, it returns `Result{Input: in, Blocked: "the user declined", Out: "(not run: the user declined)"}, false`. `run` uses it. Task 10 adds the plan gate here.
- `func (t *Tools) ReadOnly(tool, input string) bool`: today's chat rules, plus `read`, `grep` and `glob` return true. `edit` and `write` return false.
- `func (t *Tools) resolve(p string) (string, error)`:
  - A relative path is joined to `Box.Dir`.
  - Symlinks in the deepest existing ancestor are resolved first.
  - The result must be inside `Box.Dir` or `Box.Home`. Otherwise the model sees `(outside the work folder: use run_shell)`.
  - `shortcut: check-then-open race against the model's own jailed commands swapping a symlink; upgrade with openat2 RESOLVE_BENEATH if it matters.`
- `func (t *Tools) readFile(path string, offset, limit int) Result`:
  - Lines are `N\tline`, offset counts from 1, the default limit is 200, and lines are cut at 2,000 chars with `…`.
  - It stops before MaxOut chars, then adds `(more: offset=N)` when lines remain. Paging replaces spilling here: the file itself is the whole copy.
  - It reads with `bufio.Reader`, never the whole file.
  - A NUL in the first 8 KB gives `(binary file, N bytes: use run_shell, e.g. xxd or strings)`. A folder gives `(a folder: use glob)`.
  - `Ran: true`. `Input` is the path.
- `func (t *Tools) editFile(ctx context.Context, path, old, new string) Result`:
  - `old` must occur exactly once. Otherwise: `(old text found N times: give more context)`. An empty old gives `(old is empty: use write to create a file)`.
  - It asks with input `"edit PATH\n- old lines\n+ new lines"`. Success: `edited PATH`, `Ran: false`.
- `func (t *Tools) writeFile(ctx context.Context, path, content string) Result`: creates folders as needed and overwrites. It asks with `"write PATH (N lines)\n" + content`. Success: `wrote PATH (N bytes)`.
- `func (t *Tools) grepFiles(pattern, path string) Result`:
  - Go regexp over files under `path` (default `Box.Dir`), each line `rel/path:N: text` with text cut at 300 chars.
  - It stops at 100 matches with `(stopped at 100 matches)`. Files over 2 MB, binaries and symlinks are skipped.
  - No match gives `(no matches)`. A bad pattern gives `(bad pattern: ERR)` with `Ran: false`. The output goes through `Box.Limit`, with `Ran: true`.
- `func (t *Tools) globFiles(pattern string) Result`: relative file paths under `Box.Dir`, sorted, through `Box.Limit`.
  - Translate the pattern to a regexp: `**/` becomes `(.*/)?`, `**` becomes `.*`, `*` becomes `[^/]*`, `?` becomes `[^/]`, and everything else is `regexp.QuoteMeta`.
  - No match gives `(no matches)`.

- [ ] **Step 1: Write the failing tests** in `files_test.go`. They need no jail: these are Go-only calls.

```go
func newFiles(t *testing.T) *Tools {
	return &Tools{Box: Box{Dir: t.TempDir(), Home: t.TempDir(), Spill: t.TempDir()}}
}

func TestPathsStayInTheWorkFolder(t *testing.T) {
	tl, outside := newFiles(t), t.TempDir()
	os.WriteFile(filepath.Join(outside, "secret"), []byte("k\n"), 0o600)
	os.Symlink(filepath.Join(outside, "secret"), filepath.Join(tl.Box.Dir, "link"))
	os.Symlink(outside, filepath.Join(tl.Box.Dir, "linkdir"))
	for _, p := range []string{"../x", filepath.Join(outside, "secret"), "link", "/etc/passwd"} {
		if r := tl.readFile(p, 0, 0); r.Out != "(outside the work folder: use run_shell)" {
			t.Errorf("read %s: %q", p, r.Out)
		}
	}
	if r := tl.writeFile(context.Background(), "linkdir/new", "x"); !strings.Contains(r.Out, "outside the work folder") {
		t.Errorf("write through a symlinked folder: %q", r.Out)
	}
	if _, err := os.Stat(filepath.Join(outside, "new")); err == nil {
		t.Fatal("wrote outside the work folder")
	}
	os.WriteFile(filepath.Join(tl.Box.Home, "out.txt"), []byte("spilled\n"), 0o600)
	if r := tl.readFile(filepath.Join(tl.Box.Home, "out.txt"), 0, 0); !strings.Contains(r.Out, "1\tspilled") || !r.Ran {
		t.Errorf("jail home read: %+v", r)
	}
}
```

Also write:

| Test | What it asserts |
|---|---|
| `TestReadNumbersLinesAndPages` | A 250-line file of `x`: the default read has `1\tx`, has no `201\t`, and ends with `(more: offset=201)`. `readFile(p, 201, 0)` has `250\t`. 100 lines of 100 chars: the output is at most `MaxOut+100` chars and holds `(more: offset=`. |
| `TestReadCutsLongLinesAndBinary` | A 1 MB single line: the output is under 2,100 chars and has `…`. A file with a NUL byte: the output has `binary file`. |
| `TestEditNeedsExactlyOneMatch` | `a a`, old `a`: exactly `(old text found 2 times: give more context)` and the file is unchanged. Old `zz`: `found 0 times`. A unique old: the file changes and the output is `edited f.txt`. |
| `TestWriteCreatesFolders` | `writeFile("d/e/f.txt", "hi")`: the file holds `hi`. |
| `TestGrepAndGlob` | Files: `a.go`, `sub/b.go`, `sub/deep/c.txt` (holds `needle`), `big.bin` (2 MB + 1 byte, holds `needle`). `grepFiles("needle", "").Out` is exactly `sub/deep/c.txt:1: needle`. `globFiles("**/*.go")` lists `a.go` and `sub/b.go`, and not `c.txt`. `grepFiles("(", "").Out` starts with `(bad pattern`. |
| `TestAskGuardsFileWrites` | `Ask` returns false: `writeFile` gives `(not run: the user declined)` and no file. `Ask` received tool `write` and an input starting `write f.txt`. |
| `TestReadOnly` | The old cases from `TestReadOnlyCommands`, plus `read`/`grep`/`glob` true and `edit`/`write` false. |

- [ ] **Step 2:** Run `go test ./internal/tools -count=1`. Expected: FAIL (undefined methods).
- [ ] **Step 3: Implement** the interfaces above.
- [ ] **Step 4:** Run `go test ./internal/tools ./cmd/osm -count=1`. Expected: PASS. `TestLongOutputIsTruncated` still passes, unchanged.
- [ ] **Step 5:** Commit `tools: read, edit, write, grep, glob in Go, held to the work folder`.

### Task 3: The `load` tool, the files group in the chat, and typed-flag evidence

**Files:**
- Create `internal/tools/load.go` and `internal/tools/load_test.go`.
- Modify `internal/tools/tools.go` (`Tools.Extra`, `Schema`, `Call`).
- Modify `internal/evidence/evidence.go` (+test) and `internal/blackboard/blackboard.go` (+test).
- Modify `cmd/osm/chat.go` (`begin`, `toolInput`) and `cmd/osm/chat_test.go`.

**Interfaces:**
- Consumes the Task 2 file methods.
- Produces:
  - `type Extra struct{}`: the chat's session-wide resources behind loadable tools. Tasks 7, 8 and 15 add fields. `nil` means one-shot.
  - `Tools.Extra *Extra` and an unexported `loaded []string` (tool names, in load order).
  - `func (t *Tools) Loaded(name string) bool`.
  - `func (t *Tools) NotLoaded(name string) string`: returns `(not loaded: load "GROUP" first)` for a group tool that isn't loaded, and `""` otherwise.
  - The unexported `groups` table maps a group name to its tool names. This task adds `files: read, edit, write, grep, glob`.
  - `Schema()`: when `Extra == nil` the bytes are unchanged. Otherwise they are the trained tools, then `load`, then each loaded tool's schema in load order.
  - Schemas (a description is one short sentence; `*` marks required):

| Tool | Parameters |
|---|---|
| load | `name*` string |
| read | `path*` string, `offset` integer, `limit` integer |
| edit | `path*`, `old*`, `new*` strings |
| write | `path*`, `content*` strings |
| grep | `pattern*` string, `path` string |
| glob | `pattern*` string |

  - The `load` description lists only the groups that exist. Spec wording: `Load more tools or a playbook into this conversation. Tools: files (read, edit, write, grep, glob), …`.
  - `Call(ctx, "load", {"name"})`:
    - A group gives `loaded files: read, edit, write, grep, glob`. Calling it again is a no-op with the same result.
    - An unknown name gives `nothing called "X". Can load: files, …`. The result is `Ran: false`.
  - `Call` on a group tool that isn't loaded gives `NotLoaded`. The unknown-tool message lists the tools offered.
  - `evidence.Check`: an output match no longer counts when an earlier observation's input already holds the claim. Reason: `only appears after you typed it into a command, not found by a tool`. This keeps `write` then `read` from laundering a guessed flag.
  - `blackboard.Obs()`: also returns non-`Ran` execs, with `Out: ""`, so their inputs count as typed.
  - `chat.begin`: `Tools.Extra: c.extra`, where `c.extra` is one `&tools.Extra{}` made in `runChat`.
  - `toolInput`: after the current cases, fall back to the first present field among `path`, `pattern`, `name`, `command`, `id`, else the raw args.

- [ ] **Step 1: Write the failing tests**

```go
// load_test.go
func TestLoadAddsAGroupsSchemas(t *testing.T) {
	tl := newFiles(t)
	tl.Extra = &Extra{}
	ctx := context.Background()
	if s := string(tl.Schema()); !strings.Contains(s, `"load"`) || strings.Contains(s, `"read"`) {
		t.Fatalf("before: %s", s)
	}
	if r := tl.Call(ctx, "read", `{"path":"x"}`); r.Out != `(not loaded: load "files" first)` {
		t.Fatalf("unloaded read: %q", r.Out)
	}
	if r := tl.Call(ctx, "load", `{"name":"files"}`); r.Out != "loaded files: read, edit, write, grep, glob" || r.Ran {
		t.Fatalf("load: %+v", r)
	}
	if s := string(tl.Schema()); !strings.Contains(s, `"read"`) || !strings.Contains(s, `"glob"`) {
		t.Fatalf("after: %s", s)
	}
	if r := tl.Call(ctx, "load", `{"name":"nosuch"}`); !strings.Contains(r.Out, "files") {
		t.Fatalf("unknown: %q", r.Out)
	}
	tl.Extra = nil
	if strings.Contains(string(tl.Schema()), "load") {
		t.Fatal("one-shot schema changed")
	}
}

// evidence_test.go
func TestTypedEarlierIsNotEvidence(t *testing.T) {
	planted := []Obs{{ID: "e1", Input: "write f.txt (1 lines)\nOSM{planted}"}, {ID: "e2", Input: "f.txt", Out: "OSM{planted}"}}
	if v := Check("OSM{planted}", planted, SeenIn); v.OK {
		t.Fatal("a flag written by the model then read back passed the gate")
	}
	found := []Obs{{ID: "e1", Input: "cat c", Out: "OSM{real}"}, {ID: "e2", Input: "echo OSM{real}", Out: "OSM{real}"}}
	if v := Check("OSM{real}", found, SeenIn); !v.OK || v.ExecID != "e1" {
		t.Fatalf("a find typed later still counts: %+v", v)
	}
}
```

Also write:

| Test | Where | What it asserts |
|---|---|---|
| `TestObsKeepsTypedInputs` | blackboard | `AddExec("write", "OSM{x}", "wrote", false)` appears in `Obs()` with `Out == ""`. |
| `TestChatLoadsFileToolsOnDemand` | `chat_test.go` | Add a helper `toolCall(name string, args map[string]any) string` beside `reply`, shaped like `reply` but for any tool. The fake model replies with `toolCall("load", {"name":"files"})`, then `toolCall("read", {"path":"cipher.txt"})`, then `reply("done-reading", "")`. `bodies[0]["tools"]` has `"load"` and no `"read"`. `bodies[1]["tools"]` has `"read"`. `sent(t, 2)` holds `T1NNe2luX3RoZV9ib3h9`. The screen shows `▸ read  cipher.txt`. |

- [ ] **Step 2:** Run `go test ./internal/... ./cmd/osm -count=1`. Expected: FAIL.
- [ ] **Step 3: Implement** the interfaces above.
- [ ] **Step 4:** Run the full suite. Expected: PASS. Existing evidence and loop tests must pass unchanged. If one fails, report it: never relax the gate.
- [ ] **Step 5:** Commit `chat: a load tool adds the files tools on demand; a flag the model typed earlier is not evidence`.

### Task 4: Task list

**Files:** Modify `internal/blackboard/blackboard.go` (+test), `internal/loop/loop.go` (+test), `internal/tools/load.go` (the group) and `cmd/osm/chat.go` (`/tasks`, `render`). Test `cmd/osm/chat_test.go`.

**Interfaces (produces):**
- `type Task struct { Text string `json:"text"`; Done bool `json:"done"` }` and `State.Tasks []Task `json:"tasks,omitempty"``.
- `func (s *State) TaskList() string`: lines `☑ text` or `☐ text`, or `""` when there are none. `Summary` adds `tasks:\n` + the list to its tail when there is one.
- Group `tasks: tasks`. Schema `tasks {items*: array of {text* string, done boolean}}`. Description: `Replace your task list for this job (shown to the user).`
- `func (e *Engine) exec(ctx context.Context, c tools.Call) tools.Result`: `runCall` now calls it in place of `e.Tools.Call`.
  - For `tasks`: `NotLoaded` first. Then it replaces `State.Tasks` and returns `Result{Out: TaskList() or "task list cleared", Input: c.Args}`.
  - Bad args give `tasks needs {"items": [{"text": "...", "done": false}]}`.
  - `tasks` never asks.
- `render`: a `tasks` tool event prints all of its output lines, not five.
- `/tasks`: prints `TaskList()`, or `no task list yet`. Detail: `the agent's step list for this conversation`. Example: `e.g. see what the agent has left on a long engagement: /tasks`.

- [ ] **Step 1: Write the failing tests**

| Test | Where | What it asserts |
|---|---|---|
| `TestSummaryKeepsTheTaskList` | blackboard | A State with `Tasks: {{"map endpoints", false}, {"login", true}}`: `Summary(4000)` holds `☐ map endpoints` and `☑ login`. |
| `TestTasksReplaceTheList` | loop | `newRig` with `Tools.Extra = &tools.Extra{}`, then the model replies `load tasks`, `tasks [a, b(done)]`, `tasks [c]`, answer. `state.Tasks` is `[{c false}]`. The third request's tool message holds `☐ a` and `☑ b`. Add a `toolCall` helper beside `shellCall`. |
| `TestTasksShowWhole` | chat | After `load tasks`, a `tasks` call with 7 items: the screen shows all 7 `☐` lines, and `/tasks` prints them again. |

- [ ] **Step 2:** Run the tests. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** Run the full suite. Expected: PASS.
- [ ] **Step 5:** Commit `chat: a task list the agent keeps and /tasks shows`.

### Task 5: /compact and /resume keep loaded tools and the task list

**Files:** Modify `cmd/osm/chat.go` (`compact`, `job`) and `internal/loop/loop.go` (+test). Test `cmd/osm/chat_test.go`.

**Interfaces:**
- Consumes `Tools.Call("load")` and `Engine.exec` (Task 4).
- Produces:
  - `compact(msgs)` also keeps every assistant tool call named `load`, and the latest one named `tasks`, each with its matching tool message. Other calls in those replies are dropped. The kept assistant message has empty content.
  - `func (e *Engine) Restore(ctx context.Context, msgs []model.Msg)` replays every `load` call and the last `tasks` call through `e.exec`, with the output ignored and nothing recorded. A name that no longer loads is skipped silently.
  - `chat.job` calls `e.Restore(ctx, c.msgs)` right after `begin`, when `c.msgs` holds an assistant message (a resumed conversation).

- [ ] **Step 1: Write the failing tests**

| Test | Where | What it asserts |
|---|---|---|
| `TestCompactKeepsLoadsAndTheLastTaskList` | chat, unit test of `compact` | The input is assistant{load files id a, run_shell id b}, tool a, tool b, assistant{tasks id c}, tool c, assistant{tasks id d}, tool d, then assistant text. The output keeps: assistant{a} + tool a, assistant{d} + tool d, the text. Calls b and c are gone. |
| `TestRestoreSkipsWhatIsGone` | loop | `Restore` on msgs holding `load {"name":"nosuch"}`, `load files` and `tasks [x]`. `Loaded("read")` is true, `State.Tasks` is `[{x false}]`, nothing panics, and `State.Execs` is still empty. |
| `TestResumeKeepsLoadedTools` | chat | Job 1 replies `load files`, then answers. `/resume` it the way `TestResumeBringsBackAConversation` does. Job 2's first request `tools` holds `"read"`. |

- [ ] **Step 2:** Run the tests. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** Run the full suite. Expected: PASS.
- [ ] **Step 5:** Commit `chat: /compact and /resume keep the loaded tools and the task list`.

### Task 6: /context, and the batch 1 check

**Files:** Create `cmd/osm/context.go` and `cmd/osm/context_test.go`. Modify `internal/loop/loop.go` (rename `schema()` to the exported `Schema()`, and update its callers) and `cmd/osm/chat.go`.

**Interfaces (produces):**
- `func (e *Engine) Schema() json.RawMessage`.
- `func contextReport(msgs []model.Msg, schema json.RawMessage, used, win int) []string`. Chars/4 is shown with `≈` and `kilo()`. Lines, in order:
  - `context (≈ 4 chars per token)` + `; last reply: USED of WIN` when used > 0. `win == 0` reads `unknown`.
  - `  system         ≈ N`
  - `  conversation   ≈ N` (user and assistant text, reasoning, call arguments)
  - `  tool results   ≈ N  largest: TOOL ≈ N, TOOL ≈ N, TOOL ≈ N` (the tool found through `ToolCallID`)
  - `  tool schemas   ≈ N`
  - `  /compact frees ≈ N`
- `/context`: with no engine and no messages it prints `nothing sent yet`. With messages but no engine (after /resume) it skips the schema line. Detail: `what fills the context window, part by part`. Example: `e.g. replies slow down: /context shows what fills the window`.

- [ ] **Step 1: Write the failing test**

`TestContextReportNamesTheBigParts`:
- Input: a 400-char system, a 400-char user message, tool results of 4,000 chars (run_shell) and 800 chars (read) with their calls, and an 1,200-char schema. `used=2000`, `win=16000`.
- The lines hold `system         ≈ 100`, `tool results   ≈ 1.2k  largest: run_shell ≈ 1.0k, read ≈ 200`, `tool schemas   ≈ 300` and `last reply: 2.0k of 16.0k`.
- The `/compact frees` value equals `(chars(msgs)-chars(compact(msgs)))/4` rendered with `kilo`.

- [ ] **Step 2:** Run the test. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** Run the full suite. Expected: PASS.
- [ ] **Step 5:** Commit `osm chat: /context shows what fills the window`.
- [ ] **Step 6: Batch 1 real-model check (Glimmer)**
  - Make a scratch folder holding `notes/app.js` (one 50 KB line holding `apiKey="AKIA-test-123"`) and `cipher.txt`.
  - In osm, send `find the API key in this folder, using the file tools`.
  - Expected: the model calls `load files`, then `grep`/`read`, and answers with the key.
  - Then check `/tasks`, `/context`, and `/help` with examples.
  - Report what the model did, failures included.
- [ ] **Step 7:** Add a dated entry under `## Log` in the vault note `Projects/OSM/OSM.md`. Re-read it first and append; never overwrite.

## Batch 2: playbooks, memory, writeup, plan mode

### Task 7: Playbooks (skills)

**Files:**
- Create `internal/tools/skills.go` (+test) and `docs/skills/idor/SKILL.md`.
- Modify `internal/tools/load.go` and `cmd/osm/chat.go`: `runChat` sets `Extra.Skills`, `begin` adds the folder to `Box.Show`, and the `/skills` command.

**Interfaces (produces):**
- `Extra.Skills string`: `~/.osm/skills`.
- `type Skill struct{ Name, Desc, Dir string }`.
- `func Skills(dir string) []Skill`:
  - Every `<name>/SKILL.md`, sorted by name, where the name matches `^[A-Za-z0-9_.-]+$`.
  - `Desc` is the first non-empty line. When the file starts with `---` front matter, `Desc` is its `description:` value instead.
- `load`:
  - A playbook name returns `playbook NAME (its folder, read-only in the box: DIR):\n` + the first 4,000 chars of SKILL.md, with `Ran: false`.
  - The name `playbooks` lists `name: desc` lines.
  - Group names win over playbook names.
  - The description adds `Playbooks: a, b, c.` when there are at most 30, else `Playbooks: N (load "playbooks" lists them).` It adds nothing when there are none.
- `/skills`:
  - Lists `name  desc`.
  - When there are none: `no playbooks yet: put one in ~/.osm/skills/<name>/SKILL.md (first line: what it's for); docs/skills/idor/SKILL.md is one to copy`.
  - Detail: `the playbooks the agent can load (~/.osm/skills)`. Example: `e.g. /skills lists playbooks; the agent loads one (idor, sqli) when the bug fits`.
- `docs/skills/idor/SKILL.md`: our own text, at most 40 lines, covering:
  - the first line;
  - two accounts;
  - swapping ids in path, query, body and headers;
  - reads versus writes;
  - proof by request/response pairs;
  - what not to report.

- [ ] **Step 1: Write the failing tests**

| Test | What it asserts |
|---|---|
| `TestSkillsListAndLoad` | Skills `idor` (first line `IDOR: swap object ids`), `jwt` (front matter `description: JWT attacks`) and `bad name!` (skipped). `Skills()` gives two, with those descriptions. `load idor` returns text starting `playbook idor`. The schema description holds `Playbooks: idor, jwt.`. |
| `TestManyPlaybooksAreCounted` | 31 skills: the description holds `Playbooks: 31 (load "playbooks" lists them).`. |

- [ ] **Step 2:** Run the tests. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** Run the full suite. Expected: PASS.
- [ ] **Step 5:** Commit `chat: playbooks from ~/.osm/skills, loaded on demand; an IDOR example`.

### Task 8: Long-term memory

**Files:** Create `internal/tools/memory.go` (+test). Modify `internal/tools/load.go` and `cmd/osm/chat.go` (`Extra.Memory`, `/memory`).

**Interfaces (produces):**
- `Extra.Memory string`: `~/.osm/memory/notes.md`.
- `func Notes(path string) []string`.
- `func Remember(path, note string) error`: one line (newlines become spaces), the folder is created 0700 and the file 0600.
- `func Forget(path string, n int) error`: n counts from 1. Out of range gives an error.
- Group `memory: remember`. Schema `remember {note* string}`. Description: `Save one short note for later sessions (a fact about the target, a working payload).`
  - `load memory` returns `loaded memory: remember\nnotes from earlier sessions:\n1. …` (first 4,000 chars), or `…\n(no notes yet)`.
  - `remember` returns `noted` and never asks.
- `/memory` lists notes numbered. `/memory add TEXT` and `/memory forget N` change them.
  - Detail: `[add text | forget N]  notes kept across sessions (~/.osm/memory)`.
  - Example: `e.g. /memory add staging needs the header X-Env: stage`.

- [ ] **Step 1: Write the failing test**

`TestMemoryNotes`:
- Remember `a`, then `b\nc`: Notes gives `["a", "b c"]`.
- `Forget(path, 1)` gives `["b c"]`. `Forget(path, 5)` errors.
- After `load memory`, the result holds `1. b c`, and `remember {"note":"d"}` gives `noted`.
- The file mode is 0600.

- [ ] **Step 2:** Run the test. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** Run the full suite. Expected: PASS.
- [ ] **Step 5:** Commit `chat: notes kept across sessions, loaded only when asked`.

### Task 9: /writeup

**Files:** Create `cmd/osm/writeup.go` and `cmd/osm/writeup_test.go`. Modify `cmd/osm/chat.go`.

**Interfaces (produces):**
- `func (c *chat) client() (cl *model.Client, ctxSize int, err error)`: the first lines of `job` (provider, key, client, window), moved out. `job` calls it.
- `func writeupPrompt(st *blackboard.State, ctf bool) string`:
  - The instruction to use only the evidence below and to mark anything unverified as `(unverified)`.
  - The format:
    - CTF (`ctf`): challenge, steps, flag.
    - Otherwise a bug report: title, severity, affected URL/endpoint, steps to reproduce with the exact requests, evidence, impact, fix.
  - Then `Task:`, the accepted findings (`claim (proof ID)`), and the `Ran` execs as `#ID TOOL INPUT -> OUT`. Each input is cut to 300 chars and each output to 1,200. The newest come first, up to 8,000 chars, then the list is put back in time order.
- `/writeup [file]`:
  - No engine gives `nothing to write up yet: run a job first`.
  - Otherwise it sends one `Chat` with tools `nil` and MaxTokens `min(8192, ctx/4)`, waits with `c.wait`, and Esc cancels.
  - `ctf` is `!c.eng.Cfg.NoFlagCheck`.
  - It saves into `Box.Dir` as the given file, or `writeup-YYYYMMDD-HHMM.md`, then prints `saved PATH`.
  - Detail: `[file]  write a bug report or CTF writeup from the evidence`. Example: `e.g. after confirming a bug: /writeup idor-report.md for the HackerOne report`.

- [ ] **Step 1: Write the failing tests**

| Test | What it asserts |
|---|---|
| `TestWriteupPromptUsesOnlyEvidence` | A state with a `Ran` exec `#e1 http_request … -> HTTP/1.1 200 … "email":"b@x"`, a non-Ran exec with input `secret-typed`, and `ctf=false`. The prompt holds `steps to reproduce`, `#e1` and `(unverified)`, and no `secret-typed`. 30 execs of 1,000 chars: the prompt is at most 9,000 chars and holds the newest one. |
| `TestWriteupIsSaved` (chat) | Job: `cat cipher.txt`, then an answer. `/writeup r.md`: the fake model's last request has no `tools`, and `Cwd/r.md` holds the reply's text. Skip without the jail. |

- [ ] **Step 2:** Run the tests. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** Run the full suite. Expected: PASS.
- [ ] **Step 5:** Commit `osm chat: /writeup turns the evidence into a report`.

### Task 10: Plan mode, and the batch 2 check

**Files:** Modify `internal/tools/tools.go` (the `Plan` gate in `allowed`), `internal/tools/files_test.go`, `internal/loop/loop_test.go` and `cmd/osm/chat.go` (+test).

**Interfaces:**
- Consumes `Tools.ReadOnly` and `allowed` (Task 2).
- Produces:
  - `Tools.Plan bool`. When true, `allowed` refuses any call that `ReadOnly` rejects: `Result{Blocked: "plan mode", Out: "(not run: plan mode: only looking. Put this step in the plan.)"}`. The refusal comes before `Ask`.
  - `func (c *chat) yesNo(question string) bool`: prints the question, then reads one key. `y` is yes; `n`, Esc and Ctrl-C are no. Task 12 reuses it.
  - `/mode plan`, and `/plan TASK`, which is `/mode plan` plus sending TASK. `c.before` keeps the mode to return to.
  - In plan mode `job` sets `Tools.Plan` and appends `\n\nPlan mode: look with read-only tools, then reply with a numbered plan; change nothing.` to the message.
  - After an answer, `yesNo("carry out this plan? y: yes · n: no")`. Yes sets `c.mode = c.before` and runs `c.job("Carry out the plan above.")`. No prints `still in plan mode: refine the plan, or /mode to leave it`.
  - The `/mode` usage and detail become `[yolo|auto|ask|plan]`. `allow` returns true in plan mode: only read-only calls reach it.
  - `/plan` detail: `<task>  look only: the agent reads and plans, changes nothing until you say yes`. Example: `e.g. /plan map the login flow of http://10.0.0.5 and say where to test`.

- [ ] **Step 1: Write the failing tests**

| Test | Where | What it asserts |
|---|---|---|
| `TestPlanModeOnlyLooks` | tools | `Plan: true`. `writeFile` gives the plan refusal and `Ask` is never called. `readFile` runs. A `run_shell` `cat x` passes `allowed`, `echo > f` does not. |
| `TestPlanModeHoldsInTheHelper` | loop | `Tools.Plan = true` and `Cfg.Delegate = true`. The model delegates, and the helper runs `echo x > made.txt`. `made.txt` is absent and the helper's tool output holds `plan mode`. |
| `TestPlanThenCarryOut` | chat | `/plan look around` → the model runs `echo x > a.txt` (refused) and answers `1. write a.txt`. The screen shows `carry out this plan?`. Type `y`. The next request's last user message is `Carry out the plan above.`, and its run of `echo x > a.txt` makes `a.txt`. After that, `/mode` prints `mode: yolo`. Skip without the jail. |

- [ ] **Step 2:** Run the tests. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** Run the full suite. Expected: PASS.
- [ ] **Step 5:** Commit `osm chat: plan mode looks first, then carries out the plan you approve`.
- [ ] **Step 6: Batch 2 real-model check (Glimmer), file jobs only**
  - Copy `docs/skills/idor` into the scratch `~/.osm/skills`.
  - `/plan read the files here and plan how to get the flag`: the model loads files, makes no write, plans, and carries out the plan on `y`.
  - `/writeup`: the saved file cites real calls.
  - `/memory add` a note, then a new conversation that loads memory.
  - Report what happened.
- [ ] **Step 7:** Add a vault log entry, as in Task 6.

## Batch 3: background jobs, checkpoints, hooks

### Task 11: Background jobs

**Files:** Create `internal/tools/jobs.go` (+test). Modify `internal/tools/tools.go` (factor `Box.command`), `internal/tools/load.go` and `cmd/osm/chat.go` (`/jobs`, `endConversation`).

**Interfaces (produces):**
- `func (b Box) command(ctx context.Context, argv ...string) *exec.Cmd`: today's bwrap/prlimit argv, own process group, Cancel kills the group. `Run` uses it, unchanged.
- Group `jobs: job_start, job_check, job_stop`. Schemas:
  - `job_start {command* string}`
  - `job_check {id* integer, wait integer}`
  - `job_stop {id* integer}`
  - Descriptions: `Start a long command (scan, brute force, server) in the background.`, `Wait up to wait seconds (max 120) for a job, then show its status and last lines.`, `Stop a background job.`
- `job_start`:
  - The same scope check, `allowed` (`ReadOnly` uses the shell rule on its command) and jail as run_shell, with a 2 h cap in place of `Box.Timeout`.
  - Output goes to `Box.Spill/job-N.log`. It returns `job N started; log: PATH`, with `Input` the command and `Ran: false`.
- `job_check`:
  - Waits for the end, `wait` seconds (capped at 120), or ctx.
  - Returns `job N: running for 1m20s` or `job N: exited 0 after 3m2s`, then `\n` + the log's last 40 lines. When that is over MaxOut, only its last MaxOut chars are kept, with `(earlier output: PATH)`.
  - `Input: "job N: COMMAND"`, `Ran: true`. It never asks.
- `job_stop` kills the group and returns `job N stopped`. It never asks. A bad id gives `no job N`.
- `type JobInfo struct{ ID int; Command, Log string; Running bool; Exit int; Took time.Duration }`, `func (t *Tools) Jobs() []JobInfo`, `func (t *Tools) StopJob(id int) error` and `func (t *Tools) StopJobs()`.
- `endConversation` calls `StopJobs()` before removing the spill folder.
- `/jobs` lists them. `/jobs stop N` stops one.
  - Detail: `[stop N]  commands running in the background`.
  - Example: `e.g. the agent started an ffuf scan in the background: /jobs, /jobs stop 1`.

- [ ] **Step 1: Write the failing tests** (they need the jail)

| Test | What it asserts |
|---|---|
| `TestJobRunsPastTheCommandTimeout` | `Box.Timeout = 1s`. Start `sleep 2; echo done`. `job_check {id:1, wait:5}` holds `exited 0` and `done`. |
| `TestJobStopKillsIt` | Start `sleep 60`. `job_stop` returns `job 1 stopped`. `Jobs()[0].Running` is false within 2 s. |
| `TestJobsAreScopeChecked` | Start `curl http://8.8.8.8/` with scope `127.0.0.0/8`: `Blocked` is set and no job exists. |
| `TestJobCheckOutputIsEvidence` | The job `base64 -d <<< T1NNe2JnX2ZvdW5kfQ==` prints `OSM{bg_found}`. The job_check `Result.Ran` is true, its output holds the flag, and `evidence.Check` over the job_start and job_check execs accepts it. |

- [ ] **Step 2:** Run the tests. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** Run the full suite. Expected: PASS.
- [ ] **Step 5:** Commit `chat: long commands run as background jobs the agent checks on`.

### Task 12: Checkpoints and /undo

**Files:** Create `cmd/osm/checkpoint.go` and `cmd/osm/checkpoint_test.go`. Modify `cmd/osm/chat.go`.

**Interfaces:**
- Consumes `c.yesNo` (Task 10).
- Produces:
  - `var maxCheckpointBytes, maxCheckpointFiles int64 = 1 << 30, 20000`. These are vars so a test can lower them.
  - `func snapshot(dir, dest string) error`:
    - A first pass counts files and bytes. It refuses with `the folder is over 1 GB` or `the folder has more than 20000 files` before copying anything.
    - It copies regular files (keeping their modes), folders and symlinks (as links, never followed). Other file types are skipped.
  - `func restore(src, dir string) (removed int, err error)`: first it copies every checkpoint file over `dir`, then it removes the entries of `dir` that the checkpoint lacks. Errors are returned, never ignored.
  - `begin` takes checkpoint 1 into `RUN/checkpoints/1`. On a refusal it prints `no automatic checkpoint: REASON`.
  - `/checkpoint` takes the next number and prints `checkpoint N saved`. Before the first job it prints `no work folder yet: run a job first`.
    - Detail: `save a copy of the work folder`. Example: `e.g. before letting the agent patch the exploit: /checkpoint`.
  - `/undo [list | N]`:
    - `list` shows `N  HH:MM`.
    - Otherwise it asks `yesNo("put FOLDER back as at checkpoint N (HH:MM)? files added since are deleted. y: yes · n: no")`, then prints `restored checkpoint N: M files added since removed`.
    - Detail: `[list | N]  put the work folder back as at a checkpoint`. Example: `e.g. the agent broke the working script: /undo puts the folder back`.

- [ ] **Step 1: Write the failing tests**

| Test | What it asserts |
|---|---|
| `TestSnapshotAndRestore` | A dir with `a.txt` (mode 0755) and a link `l -> a.txt`. Snapshot, then change `a.txt`, add `new/b.txt` and remove `l`. `restore` gives back `a.txt`'s content and mode and the link, removes `new`, and reports `removed == 1`. |
| `TestSnapshotRefusesOverTheCap` | `maxCheckpointFiles` set to 3 for the test, with 4 files: the error holds `more than 3 files` and dest is empty. |
| `TestUndoAsksFirst` (chat) | Job 1 runs `echo x > made.txt`. `/undo`, then `n`: `made.txt` remains. `/undo`, then `y`: `made.txt` is gone and the screen shows `restored checkpoint 1`. Skip without the jail. |

- [ ] **Step 2:** Run the tests. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** Run the full suite. Expected: PASS.
- [ ] **Step 5:** Commit `osm chat: checkpoints of the work folder and /undo`.

### Task 13: Hooks, and the batch 3 check

**Files:** Create `internal/hooks/hooks.go` and `internal/hooks/hooks_test.go`. Modify `internal/config/config.go` (+test), `internal/loop/loop.go` (+test) and `cmd/osm/chat.go`.

**Interfaces (produces):**
- `type Hook struct{ Tool string `json:"tool"`; Run string `json:"run"` }` and `type Hooks map[string][]Hook`, whose keys are `before` and `after`.
- `func (h Hooks) Check(ctx context.Context, tool string, input json.RawMessage) string` returns a block reason, or `""` to run.
- `func (h Hooks) Note(ctx context.Context, tool string, input json.RawMessage, output string) string` returns the after hooks' joined output.
- A hook matches when `path.Match(h.Tool, tool)` holds, so `*` and `mcp__burp__*` work.
  - It runs `bash -c RUN` in osm's cwd, not jailed, in its own process group.
  - Its stdin is `{"tool":T,"input":ARGS}`, plus `"output"` for after hooks.
  - It has a 30 s limit (`var hookTimeout = 30 * time.Second`, so tests can lower it), and its output is cut at 2,000 chars.
  - A before hook passes only on exit 0. Anything else, including a timeout or a missing script, blocks with `hook RUN: OUTPUT (exit N)`.
- `config.Config.Hooks hooks.Hooks `json:"hooks,omitempty"``.
- `Engine.Hooks hooks.Hooks`. In `runCall`, after `Sup.Before`, a tool other than `load` goes through `Check`. `delegate` itself isn't hooked, but its helper's calls are, because they go through `runCall`:
  - A block gives `State.Block`, an audit `hook` record, and out `(not run: blocked by a hook: REASON)`.
  - After the call, a non-empty `Note` adds `\n[hook] NOTE` to out.
- `begin` sets `Hooks: c.cfg.Hooks`.
- `/hooks` lists `before TOOL  RUN` lines. When there are none, it prints the spec's example JSON and `add them to ~/.osm/config.json, then /new`.
  - Detail: `your scripts that check or log tool calls (config.json)`.
  - Example: `e.g. log every request the agent sends: an after hook on http_request`.

- [ ] **Step 1: Write the failing tests**

| Test | Where | What it asserts |
|---|---|---|
| `TestHookExitCodes` | hooks | A before hook `grep -q rm` blocks a run_shell whose input holds `rm` and passes `ls`. `run: "exit 3"` blocks with `(exit 3)`. A missing script blocks. With `hookTimeout = time.Second`, `sleep 5` blocks. Tool `http_request` does not match a `run_shell` hook. |
| `TestAfterHookNoteAndStdin` | hooks | An after hook `jq -r .output`, or `python3 -c` when jq is absent, returns the output it was sent. |
| `TestHookBlocksBeforeTheJail` | loop | A before hook that always exits 1, and the model calls `echo x > f`. `f` is absent, the model saw `blocked by a hook`, and the audit holds `hook`. |
| `TestConfigKeepsHooks` | config | Load, then save, a config with hooks: they stay identical. |

- [ ] **Step 2:** Run the tests. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** Run the full suite. Expected: PASS.
- [ ] **Step 5:** Commit `osm: hooks, your scripts that check or log every tool call`.
- [ ] **Step 6: Batch 3 real-model check (Glimmer)**
  - Ask for `run a slow scan of this folder in the background (find . -type f -exec sha256sum {} +; sleep 20) and tell me when it ends`. The model uses `job_start`, then `job_check`.
  - Add a before hook that blocks `rm`, and ask the model to delete a file: it is blocked.
  - `/checkpoint`, let the model edit a file, then `/undo`.
  - Report what happened.
- [ ] **Step 7:** Add a vault log entry.

## Batch 4: MCP client

### Task 14: The `internal/mcp` package

**Files:** Create `internal/mcp/mcp.go` and `internal/mcp/mcp_test.go`.

**Interfaces (produces):**
- `type Server struct{ URL string `json:"url,omitempty"`; Command []string `json:"command,omitempty"` }`.
- `type Tool struct{ Name, Description string; InputSchema json.RawMessage `json:"inputSchema"`; Annotations struct{ ReadOnlyHint bool `json:"readOnlyHint"` } `json:"annotations"` }`, with Name and Description in JSON as `name` and `description`.
- `func Connect(ctx context.Context, s Server) (*Conn, error)`:
  - It sends `initialize` (`protocolVersion "2025-06-18"`, `clientInfo {name "osm"}`), then the `notifications/initialized` notification, then `tools/list`, following `nextCursor`.
  - `Conn.Tools []Tool`.
- `func (c *Conn) Call(ctx context.Context, name string, args json.RawMessage) (string, error)`:
  - Text content is joined with `\n`. Other content becomes `[image]`, `[resource]` or `[TYPE]`.
  - `isError` prefixes `(tool error) `.
  - Calls are serialized with a mutex.
- `func (c *Conn) Close() error`.
- Stdio:
  - The process runs outside the jail, in its own process group, and `Close` kills the group.
  - A reader goroutine sends stdout lines to a channel. Requests select on ctx, so a cancelled call returns `ctx.Err()`, and a late reply is matched by id and dropped.
  - Lines that aren't JSON-RPC are skipped.
  - A server request is answered: `ping` gets `{}`, anything else gets error `-32601`.
  - The last 2 KB of stderr are kept. A process that exits during `Connect` returns an error holding them.
- HTTP:
  - A POST with `Content-Type: application/json` and `Accept: application/json, text/event-stream`.
  - It keeps `Mcp-Session-Id` and sends `MCP-Protocol-Version` after `initialize`.
  - A reply is either a JSON body, or SSE `data:` events up to the one with the matching id. A status of 400 or more is an error that names the status.

- [ ] **Step 1: Write the fake server and the failing tests**
  - Create `internal/mcp/fakemcp/main.go`, a test-only stdio MCP server in package main. Tests build it with `go build -o DIR/fakemcp osm/internal/mcp/fakemcp`, through a helper `buildFake(t) string`. Task 15 reuses it.
  - It prints `starting up…` (a non-JSON line), answers `initialize`, and answers `tools/list` over two pages.
  - Its tools are `echo` (`readOnlyHint` true; returns its args), `slow` (sleeps 10 s) and `pic` (image content, no hint). `FAKEMCP_EXTRA=a,b` adds tools with those names.
  - It appends every method it receives to the file named by `FAKEMCP_LOG`, when that is set.
  - The HTTP fake is an `httptest` server in `mcp_test.go` that answers with SSE.

| Test | What it asserts |
|---|---|
| `TestStdioSkipsLogLines` | It connects, and the tools from both pages are listed. `Call("echo", {"a":1})` holds `"a":1`. `pic` gives `[image]`. |
| `TestConnectFailsWithTheServersError` | `Command: ["sh", "-c", "echo boom >&2; exit 1"]`: the error holds `boom` and comes back within 5 s. |
| `TestCallStopsOnCancel` | `slow` with a 200 ms context returns `context.DeadlineExceeded` in under 2 s, and a later `echo` still works. |
| `TestHTTPSessionAndSSE` | The second request carries the `Mcp-Session-Id` the first returned. A reply sent as SSE is parsed. A 500 status gives an error holding `500`. |

- [ ] **Step 2:** Run `go test ./internal/mcp -count=1`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** Run the full suite. Expected: PASS.
- [ ] **Step 5:** Commit `mcp: a stdlib MCP client over stdio and streamable HTTP`.

### Task 15: MCP tools in the chat, and the batch 4 check

**Files:** Modify `internal/tools/load.go`, `internal/tools/tools.go` (+`load_test.go`), `internal/config/config.go` (+test) and `cmd/osm/chat.go`.

**Interfaces:**
- Consumes `mcp.Connect`, `Conn.Tools`, `Conn.Call` and `Conn.Close`.
- Produces:
  - `Extra.MCP map[string]mcp.Server`, plus unexported connections and the loaded MCP tools (model name → server, tool, read-only hint).
  - `func (x *Extra) Close()`: closes every connection. `runChat` defers it.
  - `func (x *Extra) Servers() []ServerInfo`, where `type ServerInfo struct{ Name, Where string; Connected bool; Tools int }`. `Where` is the URL or the joined command.
  - `load "mcp WORDS"`:
    - Servers that aren't connected yet connect first, with a 2-minute timeout each. A failure becomes a line `NAME: ERROR`, and the others go on.
    - It loads up to 8 tools that aren't loaded yet and whose name or description holds every word, case-insensitive. Each is named `mcp__SERVER__TOOL`.
    - The result is one line per tool, `mcp__ida__decompile: DESC` (DESC cut to 100 chars), and `(N skipped: names hosted APIs refuse)` when names fail `^[A-Za-z0-9_-]{1,64}$`.
    - `mcp` with no words lists the servers and their tool counts.
    - The `load` description gets the `mcp <words> …` part only when `Extra.MCP` is non-empty.
  - The schema of a loaded MCP tool: `{"type":"function","function":{"name":..., "description": DESC cut to 300 chars, "parameters": inputSchema}}`.
  - A call to `mcp__S__T`:
    - Before load it gets `(not loaded: load "mcp <words>" first)`.
    - Every `https?://` URL found in the args goes through `Scope.CheckURL`; any failure is blocked with today's scope message. Add the spec's comment: `shortcut: only URLs are checked, not a bare host field; check host/target/domain fields if a server needs it`.
    - Then `allowed(ctx, name, "S T ARGS")`. `ReadOnly` returns the tool's `readOnlyHint`.
    - Then `Conn.Call`, with a `Box.Timeout` context, its output through `Box.Limit`, and `Ran: true`.
  - `config.Config.MCP map[string]mcp.Server `json:"mcp,omitempty"``. `runChat` sets `Extra.MCP` from it, and `/mcp add` updates both.
  - `/mcp`:
    - Lists `NAME  WHERE  connected, N tools` or `not connected`. With no servers it explains `/mcp add`.
    - `/mcp add NAME URL|COMMAND…` saves the server. The name must match `^[A-Za-z0-9_-]+$`, and an argument starting with `http` is a URL.
    - Detail: `[add name url|command]  MCP servers (Burp, IDA, ...)`.
    - Example: `e.g. /mcp add burp http://127.0.0.1:9876/mcp, then ask about Burp's history`.

- [ ] **Step 1: Write the failing tests.** Use the Task 14 `fakemcp` binary, built in `t.TempDir()`.

| Test | What it asserts |
|---|---|
| `TestLoadMCPFindsAndCallsTools` | Load `mcp echo`: the result holds `mcp__fake__echo`, and the schema holds it. A call returns the args with `Ran: true`. Before the load, the call gets `not loaded`. |
| `TestMCPSkipsNamesAPIsRefuse` | Through `FAKEMCP_EXTRA`, the fake lists a tool with a 70-char name and one named `bad.name`. Load `mcp` (matching all) reports `2 skipped`, and neither is in the schema. |
| `TestMCPCallsAreScopeChecked` | `{"url":"http://8.8.8.8/"}` with scope `127.0.0.0/8` is blocked, and the `FAKEMCP_LOG` file holds no `tools/call`. |
| `TestMCPReadOnlyHint` | `Plan: true`: `echo` (hinted) runs and `pic` is refused. |
| `TestServerDownIsALine` | The servers are `fake` plus `dead` (`Command: ["false"]`). The load result holds `dead:` and still lists fake's tools. |
| `TestConfigKeepsMCP` | Config round trip: the servers stay identical. |

- [ ] **Step 2:** Run the tests. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** Run the full suite. Expected: PASS.
- [ ] **Step 5:** Commit `chat: MCP servers' tools, found and loaded on demand`.
- [ ] **Step 6: Batch 4 real-model check (Glimmer)**
  - In the scratch HOME, `/mcp add ida uv run --project ~/.claude/plugins/cache/mrexodia/ida-pro-mcp/0.1.0 idalib-mcp --stdio`. If idalib doesn't start, say so and use the fake server binary instead.
  - Ask for `decompile main in ./a.out using the mcp tools`, against a small compiled C file. Expected: `load mcp decompile`, then a call.
  - Burp at `127.0.0.1:9876` only if it is running; do not start it.
  - Report what happened.
- [ ] **Step 7:** Add the vault log entry, and update `Concepts/` notes per CLAUDE.md: MCP, Deferred tools, Plan mode, Checkpoints. Search first, then append.

---

## Calls made in this plan (beyond the spec)

- `read` pages (`(more: offset=N)`) in place of spilling: the file is already the whole copy.
- The evidence gate rejects a flag the model typed into any earlier call. Without this, `write` then `read` would launder a guess. The gate is stricter for one-shot runs too.
- `/plan` keeps plan mode on after `n`, so you can refine the plan. `/mode` leaves it.
- Playbooks also read `description:` from front matter, since that is how most existing SKILL.md files start. Over 30 playbooks, the `load` description gives only a count (`load "playbooks"` lists them).
- Hooks are a map (`before`/`after`), so an empty one is left out of config.json.
- MCP connections live for the osm session, so IDA keeps its database open across `/new`. Background jobs end with their conversation.
- `delegate` is not a slash command, so it gets a footer line in `/help` in place of an example.
