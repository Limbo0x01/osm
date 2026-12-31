# Development

```sh
cd agent
go vet ./... && go test -race ./...    # sandbox tests need what setup.sh installs
./build.sh                             # stamps the version from git tags
```

Go standard library only, no dependencies.

| Path | |
|---|---|
| `agent/cmd/osm` | the CLI and the chat (commands, views, side panel) |
| `agent/internal/loop` | the agent loop: model calls, tool calls, parallel batches, helpers |
| `agent/internal/tools` | the sandbox (bubblewrap), the tools, background jobs, skills, MCP |
| `agent/internal/term` | the terminal UI: screen, keys and mouse, markdown, syntax highlighting |
| `agent/internal/scope` · `evidence` | what may be touched · what counts as proof |
| `agent/internal/config` · `model` | providers and models · the OpenAI-compatible client |
| `agent/internal/supervisor` · `audit` · `hooks` | budgets and loop guards · the audit log · your hook scripts |
| `agent/internal/caido` · `report` | the Caido client · bug reports from the evidence |
| `agent/internal/lessons` | learning: masks secrets in a run, drafts a lesson, merges it with one of the same kind |
| `skills` · `lessons` | the bundled playbooks (with their licenses) · the bundled lessons |
| `ctf/` | evaluation scripts (the challenge sets aren't included) |

---

[← Benchmarks](benchmarks.md) · [All pages](README.md)
