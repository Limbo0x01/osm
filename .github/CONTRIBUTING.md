# Contributing to osm

Thanks for helping. osm is a security agent that runs commands, so a small mistake can matter. These rules keep
it safe to use and easy to review.

> [!IMPORTANT]
> Only test systems you are allowed to test. Never put API keys, real targets, client data, run folders
> (`~/.osm/runs`) or flags from a live CTF in code, tests, issues, screenshots or PRs. In tests and docs, use
> `*.test`, `example.com` and `127.0.0.1`.

## Set up

```sh
git clone https://github.com/Limbo0x01/osm.git
cd osm/agent && ./setup.sh        # bubblewrap, build, ~/.local/bin/osm
gofmt -l . ; go vet ./... && go test -race -count=1 ./...
```

You need Linux and Go 1.21+ (it fetches the version `agent/go.mod` names). Without a working bubblewrap, the sandbox tests skip themselves, so run `./setup.sh`
once before you trust a green test run.

## House rules

- **Go standard library only.** No third-party modules, including TUI libraries. If you think one is needed,
  open an issue first.
- **Do the smallest change that fully works.** Don't add options, config or abstractions nobody asked for.
  Finish everything the change touches: callers, tests, docs.
- **Keep text the model reads short.** System prompts, tool schemas and playbook descriptions are resent on
  every step, so every word costs tokens. Keep them short and exact. Engine code can be as plain and clear as
  it needs to be.
- **Add tests.** New logic gets a test. A bug fix gets a test that fails without the fix. UI changes need a live
  check, such as a tmux capture or a screenshot. Check them at 80 columns and at 140 or more (where the side
  panel appears), on a dark and a light background.
- **Keep the docs in step.** If commands, setup or safety behavior change, update `.github/MANUAL.md` and
  `agent/setup.sh` in the same PR. The README stays short: setup, results, what osm looks like, safety.
- **Treat safety-critical code with extra care.** That's the sandbox (`internal/tools`), scope and proof
  (`internal/scope`, `internal/evidence`), the masking of secrets in lessons (`internal/lessons`), the audit log
  and config file permissions. A change there needs tests and a Maintainer's review. Never weaken them without an
  issue that says why.

## Pull requests

1. For anything beyond a small fix, open an issue first (bug, feature or research proposal) and agree on the
   approach.
2. Branch from `main` (fork if you can't push). Name the branch after the area, like `loop/context-clearing`.
3. Write commit subjects as `area: what changed`, in lower case. For example: `loop: clear old tool output
   past half the window`.
4. Open the PR with the template. CI must pass, every review conversation must be resolved, and a Maintainer for
   that area must approve. A new push dismisses earlier approvals.
5. A Maintainer squash-merges it. Releases are tags on `main` (`v0.MINOR.PATCH`), which Maintainers create;
   `build.sh` stamps the version from the tag. Contributors don't tag.

## Contribution areas

| Area | Paths | Notes |
|---|---|---|
| Agent loop | `agent/internal/loop`, `internal/supervisor` | model calls, tool calls, parallel batches, context clearing, budgets, loop guards |
| Sandbox and tools | `agent/internal/tools` | bubblewrap jail, shell/HTTP/file tools, background jobs, playbook loading. **Safety-critical** |
| Scope and proof | `agent/internal/scope`, `internal/evidence` | what may be touched, what counts as a proven flag. **Safety-critical** |
| Terminal UI and CLI | `agent/cmd/osm`, `internal/term` | chat, commands, views, keys and mouse, markdown, one-shot mode |
| Models and providers | `agent/internal/config`, `internal/model` | presets, config file, OpenAI-compatible client |
| Run state, audit, hooks | `agent/internal/blackboard`, `internal/audit`, `internal/hooks` | state.json, the audit log, user hook scripts |
| MCP | `agent/internal/mcp` | the MCP client (Burp, IDA, …) |
| Learning | `agent/internal/lessons`, `agent/lessons` | lessons from proven wins. Secret masking is **safety-critical** |
| Playbooks | `agent/skills` | one folder per bug or CTF class |
| Evaluation and research | `ctf/`, `agent/RESEARCH_landscape.md`, `agent/PLAN.md` | benchmarks, experiments, plans. The challenge sets aren't in the repo |
| Setup, build, docs | `agent/setup.sh`, `agent/build.sh`, `.github/README.md`, `.github/MANUAL.md` | install path and user docs |

### Playbooks

Put each playbook in its own folder, `agent/skills/<name>/SKILL.md`. Start it with a `description:` front-matter
line that says what it is and when to use it.

- **Length:** the agent loads the first 4000 characters, so put what matters first.
- **Sources:** credit them in `agent/skills/README.md`, with the license text in `agent/skills/LICENSES/`, not
  inside the playbook. Keep links pointing at the real repositories.
- **Licenses:** only MIT, Apache-2.0 or CC BY sources.
- **Check:** `TestBundledPlaybooksLoad` must pass.

### Lessons

Lessons are written by osm itself (see `agent/lessons/README.md`). To share one, copy its folder to
`agent/lessons/`, delete the `source:` line, and check that it has no hosts, keys or flags. It must come from a
target you're allowed to test.

## Roles

| Role | Does | GitHub access |
|---|---|---|
| **Founder** | Sets direction and scope. Owns the repo, its settings, the license, the security policy and the roles. Has the final say. | Admin |
| **Maintainer** | Owns areas in `CODEOWNERS`. Reviews and merges PRs there, triages issues, handles security reports, cuts releases. | Maintain |
| **Core Contributor** | Contributes regularly in an area. Reviews PRs (advisory), triages issues, mentors newcomers. | Triage |
| **Contributor** | Anyone with a merged PR, docs fix or playbook. | Read (fork and PR) |
| **Researcher** | Runs evaluations and experiments: benchmarks, model comparisons, learning studies, new playbooks from research. Shares results as reports or PRs, and may never write engine code. | Read or Triage |

How people move up:
- **Core Contributor:** about five merged PRs, or steady reviews, in one area. A Maintainer nominates them.
- **Maintainer:** a Core Contributor with sustained, careful work, nominated by the Founder. Agreed openly in the
  maintainers' channel.

Inactive Maintainers step back to Core Contributor after six months; they can ask to come back.

## License

osm is [MIT licensed](../LICENSE). By sending a contribution you agree it's licensed under the same terms.
Playbooks adapted from other projects keep their own notices in `agent/skills/LICENSES/`.

## Also read

[Code of conduct](CODE_OF_CONDUCT.md) · [Security policy](SECURITY.md) · [README](README.md) · [Manual](MANUAL.md)
