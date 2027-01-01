# Getting started

## What you get

| | |
|---|---|
| **Recon that follows leads** | From one domain to the company's other domains, networks and hosts, asking [public sources](recon-and-graph.md#recon). It remembers each target, so a new chat goes on where the last one stopped. |
| **A sandbox for every command** | Your files are read-only and your home folder is hidden. The network is off until you name a target in scope, and then [reaches only the scope](hunting.md#scope-and-network). |
| **You decide what runs** | [Four modes](hunting.md#modes): run everything (requests that may change something as your test account still ask), ask before changes, ask before every command, or plan only. |
| **Goals** | [`/goal`](automation.md#goals) keeps it working in rounds until the goal is reached, with a check after each round. |
| **Claude Code can guide it** | Your own model does the long work, and Claude [sets the goal, reads short summaries and corrects the course](automation.md#let-claude-code-guide-osm). `setup.sh` connects the two. |
| **Helper agents** | It splits work between [up to 4 helpers](automation.md#agents) at once. Each has its own context, and can have its own model. |
| **Your tools** | [Caido](tools.md#work-with-caido) and [nuclei](tools.md#scan-with-nuclei), and Burp, IDA or [REA](https://www.npmjs.com/package/rea-agents) through MCP. It uses what is installed: nmap, ffuf, sqlmap, … |
| **It learns from its wins** | After a proven flag or a finished report it offers to save a lesson, with secrets and hosts masked first. |
| **It knows when to stop** | It [slows down or stops](hunting.md#when-osm-stops-by-itself) when the target says "too many requests", locks an account or shuts it out. |
| **A terminal UI built for this** | Live output, colored diffs, search over the whole session, the mouse, and a side panel with tasks and findings. |

## Requirements

- **Linux.** The sandbox is [bubblewrap](https://github.com/containers/bubblewrap), which is Linux-only. On a Mac, osm runs in a small Linux VM: see [On macOS](#on-macos).
- **Go 1.21 or newer** to build it; it fetches the exact version osm needs by itself. `setup.sh` installs your distribution's if there is none; if that one is older, get it from [go.dev/dl](https://go.dev/dl/).
- **A model that can call tools**: an API key for a hosted model, or a model server on your machine (see below).
- The tools you want the agent to use (curl, nmap, ffuf, sqlmap, nuclei, python3, …). It uses whatever is
  installed on your machine.
- Optional: `wl-copy`, `xclip` or `xsel`, so copies reach your system clipboard.

## Install

```sh
git clone https://github.com/Limbo0x01/osm.git
cd osm/agent
./setup.sh
```

`setup.sh` installs Go, bubblewrap, prlimit, passt and nftables if they're missing. On Ubuntu 24.04 and later it also adds the AppArmor
rule bubblewrap needs there, and from 25.04 on it disables Ubuntu's stricter one; this affects only bubblewrap. Then it builds osm and its [graph](recon-and-graph.md#the-graph) (for which it installs a C++ compiler, cmake and SQLite if they're missing), links osm as `~/.local/bin/osm` (and, if that folder is not on your `PATH`, as on Kali, in `/usr/local/bin` too, so that `osm` works at once) and
copies the bundled playbooks to `~/.osm/skills` and lessons to `~/.osm/lessons`, and updates the ones you have, except files you edited. It asks for sudo only for the system-wide parts, and it is safe to run again.
If you have Claude Code, it also adds osm there as an MCP server, once, so that Claude can [guide osm](automation.md#let-claude-code-guide-osm). To undo that: `claude mcp remove --scope user osm`.
At the end it offers to install the programs [recon](recon-and-graph.md#recon) uses (subfinder, BBOT, Amass, naabu, nmap) if you miss some. `osm -install-tools` does that later, and `osm -ctf-tools` gets [those for CTFs](tools.md#tools-for-ctfs).

<details>
<summary>Or by hand</summary>

```sh
sudo apt install bubblewrap util-linux passt nftables   # or dnf / pacman
cd osm/agent && ./build.sh                    # builds ./osm
./dashboard/build.sh                          # /graph; needs g++ make cmake libsqlite3-dev, and for its window libx11-dev libegl-dev libgles-dev
mkdir -p ~/.local/bin
ln -s "$PWD/osm" ~/.local/bin/osm
mkdir -p ~/.osm && cp -rn skills lessons ~/.osm/   # playbooks + lessons, yours kept
osm -version
```

On Ubuntu 24.04+, if `bwrap --ro-bind / / true` fails with "Operation not permitted", run `./setup.sh` once: it
adds `/etc/apparmor.d/bwrap`.
</details>

To update: type `/update` in osm, or run `osm -update` in a terminal, then restart any osm that's open. When it opens, osm asks
GitHub (your clone's `origin`) whether a newer release is out and tells you; `"noUpdateCheck": true` in `~/.osm/config.json`
turns that off. An update adds new playbooks and keeps your edits: your own commits stay on your branch, uncommitted changes are set aside for a moment and put back, untracked files stay where they are, and only a real conflict stops it, with your work intact.
If it needs to install a system package it must ask for your password: use `osm -update` then.
The update also builds the graph. If `/graph` says that it isn't built, run `./setup.sh` in `osm/agent` once.
From v0.2.42 or older, update once by hand: `git pull && ./setup.sh` in `osm/agent`.

### On macOS

The sandbox needs Linux, so on a Mac osm runs in a small Linux VM made with [Lima](https://lima-vm.io). The VM sees one folder of
your Mac, `~/osm-work`, and nothing else.

```sh
brew install lima
mkdir -p ~/osm-work
limactl start --name=osm --cpus=4 --memory=4 --containerd=none --mount-only ~/osm-work:w template:ubuntu-24.04
limactl shell osm        # a shell in the VM. There, once:
git clone https://github.com/Limbo0x01/osm.git ~/osm && ~/osm/agent/setup.sh
```

After that, from the Mac: `cd ~/osm-work && limactl shell osm osm`. Everything else in this manual then works as on Linux.

- **Keep `--mount-only`.** Without it Lima shares your whole home folder with the VM, read-only, and the agent's commands could read it.
- **A model server on the Mac** (Ollama, LM Studio) is at `host.lima.internal` from the VM, for example
  `http://host.lima.internal:11434/v1`. osm doesn't find it there by itself: in `/connect`, pick `other` and give that address.
- **Claude Code on the Mac** can guide the osm in the VM: `claude mcp add --scope user osm -- limactl shell osm osm -mcp`.
- **Copies** reach the Mac's clipboard in terminals that allow OSC 52 (iTerm2, kitty, WezTerm, Ghostty). In others, the last copy is in
  `~/.osm/clipboard.txt` in the VM.
- **Programs built for Intel**, as most CTF binaries are, don't run in the VM of an Apple Silicon Mac by themselves. Add `--rosetta` to
  `limactl start`, or install `qemu-user` in the VM.
- `limactl stop osm` stops the VM, `limactl start osm` starts it again, `limactl delete osm` removes it. Your work folder stays.

This way is new. It is checked in a Lima VM on Linux, not yet on many Macs: please [open an issue](https://github.com/Limbo0x01/osm/issues) if a step fails on yours.

## Pick a model

Start `osm` and connect a provider once. osm saves it in `~/.osm/config.json`:

```
/connect                pick a provider, paste its key (or leave it empty to use e.g. $ANTHROPIC_API_KEY)
/model                  pick the model: ↑/↓ and Enter, or its number; ←/→ sets thinking; s: this chat only
```

Known providers: `anthropic`, `openai`, `openrouter`, `gemini`, `deepseek`, `mistral`, `xai`, `groq`,
`cerebras`, `together`, `fireworks`. For any other OpenAI-compatible API, pick `other` and fill in a name,
its address and a key. osm asks the server for its models before it saves, so a wrong key or address shows right away.

**Free, with nothing to install:** make a key at [openrouter.ai/keys](https://openrouter.ai/keys), type `/connect openrouter`,
paste it, and press Enter on `openrouter/free` (OpenRouter picks a free model that is up) or choose one under "free".
OpenRouter allows 20 free requests a minute and 50 a day (1,000 a day once you have bought $10 of credits); each step
osm takes is at least one. The hosts of free models may keep or train on what they are sent: fine for chatting and CTFs, not for
private targets or bugs you haven't reported.

**Local models** show up in `/models` by themselves when they are running on their usual port:

| Server | Port |
|---|---|
| llama.cpp `llama-server` | 8090, 8001 or 8080 |
| Ollama | 11434 |
| LM Studio | 1234 |
| vLLM | 8000 |

```sh
llama-server -m model.gguf --jinja -c 32768 --port 8090    # --jinja turns tool calling on
```

Don't start `llama-server` with `--tools`. That lets anything on your machine run commands through it, so osm
refuses web jobs while it is on.

The model has to support tool calling. Small local models work for simple tasks; real targets need a strong model.

---

[All pages](README.md) · [Hunting →](hunting.md)
