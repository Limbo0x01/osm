# Troubleshooting and questions

## Troubleshooting

Run `/doctor` first. It checks the model server, the key, the sandbox, the kill switch, the clipboard and your tools.

| Problem | Fix |
|---|---|
| `osm: command not found` | run `./setup.sh` in `osm/agent` again and read its last lines: it says if something stopped it, and puts osm on your `PATH` |
| `the bubblewrap jail is not usable` | run `agent/setup.sh`. On Debian with `kernel.unprivileged_userns_clone=0`: `sudo sysctl kernel.unprivileged_userns_clone=1` |
| `network sandbox: …` | run `agent/setup.sh` again: jobs with a target need `passt` and `nftables`, and a network connection. On Ubuntu 25.04 and later, and systems built on it, an AppArmor profile (`bwrap-userns-restrict`) is in the way: `setup.sh` disables it and gives bubblewrap a profile of its own, as on 24.04. It asks for your password, so run it in a terminal |
| `blocked by scope: … is not an allowed target` | if you may test that host, add it with `/scope` (list the old ones too: it replaces the list) |
| `Could not resolve host` or `No route to host` in a command | the host isn't in the scope: see [Scope and network](hunting.md#scope-and-network) |
| the agent says it has no network | name the target in your message, by URL, host or address |
| `… doesn't answer` / connection refused | start the model server, or `/models` to pick another |
| the model answers but never runs anything | it needs tool calling: `llama-server --jinja`, or another model |
| `not run: the model server … --tools` | restart `llama-server` without `--tools` |
| every job stops at once | delete `~/.osm/KILL` |
| a copy doesn't reach the clipboard | install `xclip` or `wl-copy`; `/clip` shows the last copy |
| `the graph isn't built yet` | run `agent/setup.sh` once, in the folder you cloned osm into |
| a new command says "unknown command" | restart osm after updating |

## Questions

**What is a bug bounty agent?** An AI model with tools: it looks at a target, runs commands and requests, reads the answers and decides
what to try next. osm adds what a bug bounty hunt needs around it: a scope, a sandbox, test accounts, proof and reports.

**Can it run on a local model, for free?** Yes: llama.cpp, Ollama, LM Studio or vLLM. The [results for access bugs](benchmarks.md#how-well-it-finds-access-bugs) come from a 30B model on one
machine. The model has to support tool calling.

**Will it find bugs by itself?** Sometimes. On practice apps it had never seen, it found about [two access leaks in three](benchmarks.md#how-well-it-finds-access-bugs).
It misses things, so a quiet hunt doesn't mean there is no bug. Read the evidence before you report.

**Can I use it on HackerOne, Bugcrowd or Intigriti programs?** Only where the program's rules allow automated tools and AI. Set the scope,
the header and the request rate the program asks for with [`/scope` and `/rules`](hunting.md#scope-and-network).

**Does it run on Windows or macOS?** On macOS in a small Linux VM: see [On macOS](getting-started.md#on-macos). On Windows it is not tested; WSL 2 is Linux, so it may work there.

---

[← Safety](safety.md) · [All pages](README.md) · [Benchmarks →](benchmarks.md)
