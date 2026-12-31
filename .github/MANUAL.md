# osm: the manual

Everything in detail. The [README](README.md) has the short version: setup, results and what osm looks like.

| | |
|---|---|
| **Set up** | [What you get](#what-you-get) · [Requirements](#requirements) · [Install and update](#install) · [Pick a model](#pick-a-model) |
| **Start** | [Use it](#use-it) · [A hunt, start to finish](#a-hunt-start-to-finish) · [Workspaces](#workspaces) · [Scope and network](#scope-and-network) · [Modes](#modes) |
| **Look around** | [Recon](#recon) · [osm in the browser](#osm-in-the-browser) · [The graph](#the-graph) |
| **Prove bugs** | [Access bugs with two test accounts](#prove-access-bugs-with-two-test-accounts) · [Injections](#prove-injections) · [XSS and SSRF](#prove-xss-and-ssrf) · [When osm stops by itself](#when-osm-stops-by-itself) |
| **Other tools** | [nuclei](#scan-with-nuclei) · [Caido](#work-with-caido) · [What osm knows](#what-osm-knows) |
| **Let it work alone** | [Goals](#goals) · [Helper agents](#agents) · [Claude Code guides osm](#let-claude-code-guide-osm) · [Claude Code does the job](#let-claude-code-do-the-job-itself) · [One job from the terminal](#one-ctf-challenge-no-chat) |
| **Look up** | [Commands](#commands) · [Keys and mouse](#keys-and-mouse) · [Where things live](#where-things-live) · [Troubleshooting](#troubleshooting) · [Questions](#questions) |
| **Safety** | [What the agent can and can't touch](#safety-what-the-agent-can-and-cant-touch) |
| **Results in full** | [Access bugs](#how-well-it-finds-access-bugs) · [CTF challenges](#how-well-it-solves-ctf-challenges) · [Tokens](#lean-on-tokens) |
| **The code** | [Development](#development) |

## What you get

| | |
|---|---|
| **Recon that follows leads** | From one domain to the company's other domains, networks and hosts, asking [public sources](#recon). It remembers each target, so a new chat goes on where the last one stopped. |
| **A sandbox for every command** | Your files are read-only and your home folder is hidden. The network is off until you name a target in scope, and then [reaches only the scope](#scope-and-network). |
| **You decide what runs** | [Four modes](#modes): run everything (requests that may change something as your test account still ask), ask before changes, ask before every command, or plan only. |
| **Goals** | [`/goal`](#goals) keeps it working in rounds until the goal is reached, with a check after each round. |
| **Claude Code can guide it** | Your own model does the long work, and Claude [sets the goal, reads short summaries and corrects the course](#let-claude-code-guide-osm). `setup.sh` connects the two. |
| **Helper agents** | It splits work between [up to 4 helpers](#agents) at once. Each has its own context, and can have its own model. |
| **Your tools** | [Caido](#work-with-caido) and [nuclei](#scan-with-nuclei), and Burp, IDA or [REA](https://www.npmjs.com/package/rea-agents) through MCP. It uses what is installed: nmap, ffuf, sqlmap, … |
| **It learns from its wins** | After a proven flag or a finished report it offers to save a lesson, with secrets and hosts masked first. |
| **It knows when to stop** | It [slows down or stops](#when-osm-stops-by-itself) when the target says "too many requests", locks an account or shuts it out. |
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
rule bubblewrap needs there, and from 25.04 on it disables Ubuntu's stricter one; this affects only bubblewrap. Then it builds osm and its [graph](#the-graph) (for which it installs a C++ compiler, cmake and SQLite if they're missing), links osm as `~/.local/bin/osm` (and, if that folder is not on your `PATH`, as on Kali, in `/usr/local/bin` too, so that `osm` works at once) and
copies the bundled playbooks to `~/.osm/skills` and lessons to `~/.osm/lessons`, never over one you already have. It asks for sudo only for the system-wide parts, and it is safe to run again.
If you have Claude Code, it also adds osm there as an MCP server, once, so that Claude can [guide osm](#let-claude-code-guide-osm). To undo that: `claude mcp remove --scope user osm`.
At the end it offers to install the programs [recon](#recon) uses (subfinder, BBOT, Amass, naabu, nmap) if you miss some. `osm -install-tools` does that later, and `osm -ctf-tools` gets [those for CTFs](#tools-for-ctfs).

<details>
<summary>Or by hand</summary>

```sh
sudo apt install bubblewrap util-linux passt nftables   # or dnf / pacman
cd osm/agent && ./build.sh                    # builds ./osm
./dashbaord/build.sh                          # /graph; needs g++ make cmake libsqlite3-dev, and for its window libx11-dev libegl-dev libgles-dev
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

## Use it

Start osm in the folder you want the agent to work in. That folder is the only place it can write.

```sh
mkdir -p ~/hunts/acme && cd ~/hunts/acme
osm
```

The first time, osm asks you to name a [workspace](#workspaces). After that it shows your workspaces: pick one, or start a new one.

```
/scope app.acme.test,api.acme.test      what it may touch (default: this machine only)
/mode auto                              ask me before anything that changes something
find the login flow on https://app.acme.test and test it for auth bypasses
```

Type normally to give it a task, and follow up the same way. Press Esc to stop a job. Type `!cmd` to run a
command yourself; its output joins the conversation. (`!cmd` runs in your own shell, not in the sandbox.)

### A hunt, start to finish

1. **Check the setup**, the first time: `/doctor`. `jail` and `network` should both show ✓.
2. **Set the scope** from the program's rules (see below).
3. **Pick a mode**: `/mode auto` on a live target, or `/plan <task>` to see the plan before anything changes.
4. **Give it a task that names the target**: "test `https://app.acme.test/orders` for IDOR, my account is user 41".
   Say what you know: accounts, headers, what the program forbids. One bug class at a time works best.
5. **Watch and steer.** Output streams live. Esc stops a job, your next message corrects it, `/btw` asks something on
   the side. Long scans run in the background: `/jobs`, `/jobs stop 1`.
6. **Check what it proved**: `/findings`. Read the evidence yourself before you report anything.
7. **Write it up**: `/report acme.md` writes the proven bugs straight from the evidence, or `/writeup idor-report.md` has the
   model write it. After a `/writeup` osm offers to save a lesson for next time: y or n.
8. **Next target**: `/workspace new shop`, then its scope. `/workspace` goes back to the first one.

### Workspaces

One for each target or program. It keeps the scope with what is out of it (`!host`), the `/rules`, the test accounts, the notes (`/memory`)
and the chats (`/resume`). Models, keys, playbooks, lessons, MCP servers and Caido are the same in all of them.

| | |
|---|---|
| `/workspace` or `/ws` | pick another one |
| `/ws new shop` | make one and go there. It may touch only this machine until you set its `/scope` |
| `/ws show` | everything it holds |
| `/ws delete shop` | delete its scope, rules, accounts and notes, after asking. Chats and evidence stay in `~/.osm/runs` |
| `osm -w shop` | in a terminal: open it without asking. Goes with `-goal` and the other flags too; without it they use the one opened last |

- Switching starts a new conversation, so nothing of the last target reaches the model. Two terminals can work in two workspaces.
- osm enforces the scope, the header and the rate. A rule in words, such as "no testing of the checkout", goes in with
  `/rules note no testing of the checkout`: the agent is told it in every conversation, but nothing blocks it from breaking it.
- Already used osm before? The first workspace takes over your scope, rules, accounts, notes and chats.

### Scope and network

`/scope` alone shows the scope and how to write one. `/scope <targets>` **replaces** it, and it stays set in this [workspace](#workspaces).
`/scope file ~/acme/scope.txt` reads it from a file: one or more targets on a line, `#` starts a comment. osm reads the file once, so run it again
after a change. One entry it can't read, and the old scope stays.

| Write | Covers |
|---|---|
| `app.acme.test` | that host only, not its subdomains |
| `*.acme.test` | every subdomain, not `acme.test` itself: add that too if the program lists it |
| `!pay.acme.test`, `!10.10.11.9` | never this one, even when something else covers it |
| `10.10.11.5`, `10.10.11.0/24` | an address, a network |
| `app.acme.test *.acme.test 10.10.11.0/24` | all of them: spaces or commas between |

The network of Docker containers on this computer, such as `172.18.0.0/16`, counts as this machine: osm treats what runs there as your own lab.

Not accepted: URLs, ports. List each host a wildcard doesn't cover, including the ones the app needs, such as
its login or API host; a redirect to a host that isn't listed goes nowhere.

A name under a wildcard opens once osm has seen it: in your message, a command, a file or an answer. One that points to a
private address opens nothing, unless that network is in the scope as well.

What programs ask for goes on every request, also those of tools the agent runs through `curl`:

```
/rules header X-Bug-Bounty: your-handle     a header the program wants to see
/rules note no testing of the checkout       a rule in words: the agent is told, nothing enforces it
/rules rate 5                                at most 5 new connections a second, for everything the agent runs
```

When a target answers "too many requests" (429), osm sends nothing more until the time it names, half a minute at most.
That covers osm's own requests, not tools like `ffuf` in a shell command: `/rules rate` holds those back.

The agent has no network until one of your messages names a target in the scope, such as `https://app.acme.test/login`,
`app.acme.test` or `10.10.11.5`. From then on it can reach everything in the scope, and nothing else, until `/new`.
The firewall works by address: on a shared CDN, other sites on the same address stay reachable, so check what runs.

Tools that need the open internet can't work in there. For subdomains, DNS and the like use [`/recon`](#recon), which asks public
services from outside the sandbox, or run a tool yourself with `!`. Then put the hosts you may test in the scope:

```
!subfinder -d acme.test -silent
/scope app.acme.test,api.acme.test,staging.acme.test
```

### Recon

```
/recon acme.test              # or "Acme Corp", or AS64500
/recon                        # the map so far
/fast-hunt acme.test          # no investigation: live hosts, old addresses with parameters, then a tool per kind of bug
```

osm investigates what belongs to a target: it looks something up, asks what the answer changes, and follows the lead that tells it most. A mail
server's network gives the company's registered name, that name gives its address space, a sister network a firm it once bought. It keeps a map of
domains, networks, hosts and how each was found, with the leads still open, in `~/.osm/recon/`. Run `/recon acme.test` again next month and it goes on.

- **The target sees nothing** of the lookups. They go to public services: crt.sh, Cert Spotter, CAIDA, RIPEstat, Cloudflare DNS, Shodan
  InternetDB, Microsoft and GitHub. Those services do see the names osm asks about, and your address. DNS questions go through public
  resolvers, which pass them on to the target's name servers.
- **Subdomains** come from [subfinder](https://github.com/projectdiscovery/subfinder), [BBOT](https://github.com/blacklanternsecurity/bbot) (passive
  modules only) and [Amass](https://github.com/owasp-amass/amass), whichever you have, side by side. That takes up to two minutes for a domain.
- **Something missing?** `/tools` shows it and `/install-tools` installs it: Go programs into `~/go/bin`, BBOT with `uv` or `pipx`, the rest with your
  package manager. That one needs your password, so run `osm -install-tools` in a terminal for it. `/update-tools` updates what osm installed.
- **One program feeds the next.** osm knows how to call each installed program, and that its result goes into a file for the next one: naabu's ports into nmap
  and httpx, httpx's live servers through `jq` into nuclei. Ask in plain words: `find the live servers in hosts.txt and scan only those with nuclei`.
  What the recon tools find is there for commands too: `~/recon-names.txt`, `~/recon-targets.txt`, `~/recon-ports.txt`, `~/recon-urls.txt` and `~/recon-hosts.csv` in the
  sandbox's home, restored there when a conversation opens the investigation again. A list of common paths for ffuf and gobuster comes with osm (`~/words.txt`).
- **Saved for you** in `~/.osm/recon/<target>/`: `hosts.csv` (each host with its addresses, network, page, open ports and sources, for a spreadsheet), `leads.csv`,
  lists for other programs with a line each (`names.txt`, `targets.txt`, `ports.txt`, `urls.txt`) and each run's report as `report-DATE-TIME.md`.
- **The report is checked.** Names and addresses in it that stand in no answer are listed under it, and so are domains it would add to the scope without a
  sign that they are the target's, and names nobody looked up.
- **Wildcards.** Where any made-up name resolves, osm compares each host's page and certificate with those of a name nobody has. A bot check is named, once,
  and left alone.
- **Found isn't allowed.** osm looks at a host itself (`recon_probe`) only if `/scope` holds it. At the end it lists the hosts worth adding.
- **Screenshots** of what it looked at are in `~/.osm/recon/<target>-shots/` and in the map's `.md` file (needs Chrome or Chromium).
- **Ports** (`recon_ports`): the 1000 usual TCP ports of a few hosts that earn it, with [naabu](https://github.com/projectdiscovery/naabu), then `nmap` on the
  open ones. In the scope only, at most 300 a second, or your `/rules rate`, and never with `-look`. Some programs forbid port scans: say so in your task.
- **"Not clear whose" stays that way** until there is a sign: the same Microsoft tenant or organisation, their name on a network they use, or a quote
  from an answer. A bought company may be theirs and still not in the program: check its rules.
- Better with keys: `GITHUB_TOKEN` (no rights needed) for code search, and Chaos, GitHub and Shodan keys in subfinder's own config.

**See it as a graph:** `/graph acme.test`. [Here is how to use it](#the-graph).

The map is also the agent's memory of a target. Name a target in any message and osm opens its map, or starts one if the target is in the scope, and
tells the model what was tried there, what came back, what was proven and what it concluded, so a new chat goes on instead of starting over. The model
looks up the rest itself: one asset, a word such as `nginx`, or the whole answer of an earlier call. Several osms can share a map. Targets given only as an IP address aren't remembered yet.

One-shot: `osm -recon acme.test`, with `-scope` to allow looking at hosts. The method follows Jason Haddix's talk
["Recon like an adversary"](https://www.youtube.com/watch?v=SVfFpVig-nw).

### osm in the browser

`/graph` prints an address. Open it, and you can do a whole hunt there, from the scope to the report, without going back to the terminal.

<p align="center">
  <img src="../agent/dashbaord/docs/img/6-panel.png" alt="osm in the browser: the graph of a made-up target, osm's own console under it, a question about a request with Allow and Deny, and beside it next steps, findings with their evidence, targets, scope, rules and accounts" width="100%">
</p>

- **The console is osm's own screen.** Every command, menu and question of the terminal is there, and Tab, the arrows and paste work as usual. A click on a
  `●` opens the whole output. Both stay in step, so you can type in either.
- **Commands** (`Ctrl+K`) lists every command with its options. A click puts it on the input line, and Enter runs it.
- **Scope** comes first. **Hunt** beside a domain puts `/fast-hunt` with it on the input line, and Enter starts it.
- **Next steps** are the best things to do next, and why: live hosts that nobody has tested, addresses that only a script names, open leads. Click a node in the
  graph and they are about that node. **Start** starts one.
- **Allow or deny** what osm asks about. A click answers only the question you see, and no other button works until you did.
- **Findings** come with the evidence that proves them, and a button for the report.
- A command that has to wait for the running job is shown at the top, with **Cancel** (Backspace in the terminal). **Stop** doesn't start it.
- Helpers and background jobs each have a **Stop**. Scope, rules, accounts, mode, thinking and model are there to change.
- **Make it yours:** **Simple** hides what a hunt rarely needs (model, thinking, workspace, tokens, targets, rules, accounts, files); all of it still works
  from the console. Drag the bars between the parts to make them bigger or smaller (a double click puts one back), click a title to fold its part, and
  **A−** and **A+** change the size of the text. Your browser remembers it for the next page.

Your scope and `/mode` count for every click, as in the terminal. The page is only on this computer (127.0.0.1), behind an address with a secret in it. Whoever has
that address can do what you can do in the terminal, `!` commands too, so don't share it. `/graph` again closes the page, and the next one gets a new address.
On a server, osm also prints the `ssh -L` command that brings the page to your own computer.

### The graph

`/graph acme.test` puts the recon map of a target in that page, as a picture that grows while the agent works. It opens during a job too, `/graph` alone with the target of that job. Before any work it shows what your [`/scope`](#commands) names; it follows when you change the scope or start a hunt on another target. You can start the agent's next job from it.

**1. Have a map.** `/recon acme.test` makes one. A target in your `/scope` that you name in a message gets one too.

**2. Open it.**

```
/graph acme.test              # opens a window with the graph, and prints the address of the page
/graph                        # the page, with the map you work on; then a space: the targets you worked on, the latest first
/graph test-your-pc           # a made-up graph of 1 million nodes: is this computer fast enough?
osm -graph acme.test          # without the chat; the jobs below need the chat
```

`/graph` again closes it, and `/graph other.test` shows another map in the same page. On a server without a screen there is only the page.

**3. Look around.** Drag the background to move, turn the wheel to zoom, press `F` to see everything. Click a node for its details and links. The colors are
explained at the bottom. What nobody has shown to be theirs is see-through; what is somebody else's, such as a CDN, is dark gray. Drag a node and it stays
where you put it, with what hangs on it.

- **Double-click a node** to open it alone, with what is around it, in a new tab (in the window: a second window). The first one stays as it is.
- **A dark node with a light ring doesn't respond:** it has no address, or osm found no web server or open port there. The ring goes when it answers.
- **The blue word beside a name** is the operating system: `Windows`, or `Linux (Ubuntu)` if the distribution is known too. osm takes it from what the host's
  programs say, such as `Apache/2.4.41 (Ubuntu)`, `Microsoft-IIS` or an SSH banner, and from nmap. Many hosts don't tell, so they have none.
- **The orange word beside a name** is the firewall or CDN before it, such as `Cloudflare`, or else its software. A click shows both. osm reads them from the
  headers, cookies and pages it gets, from port scans, and from `wafw00f`. "Behind Cloudflare" means that requests pass it, not that its firewall rules are on.

<p align="center">
  <img src="../agent/dashbaord/docs/img/5-hosts.png" alt="The graph of a made-up target: hosts that don't respond are dark with a light ring, orange words name Cloudflare, Akamai or nginx, blue words Windows or Linux, and the endpoints found in JavaScript hang on their host" width="85%">
  <br>
  <sub>Dark with a ring: not responding. Orange: the firewall, CDN or software. Blue: the system. Around <code>app.acme.test</code>: endpoints from its JavaScript. A made-up target.</sub>
</p>

**4. Find what matters.**

| Key | |
|---|---|
| `/` | find nodes by a part of their name, such as `admin`; Enter or `N` goes to the next one, Esc ends it |
| `1` `2` `3` `4` | only findings, live hosts, what is in scope, or what is new; the same key again, or `A`, shows all |
| `W` | color hosts by the work done: untouched, looked at, tested with nothing proven, has a finding |
| `S` `H` `Del` | with a node picked: focus on it and what is around it, hide it, delete it |
| `A` `Z` | show all again, undo |
| `C` | copy the node's name |
| `M` | animation off or on, for a slow computer; it stays so in every graph |
| `G` | the look of a 16-bit game, or the usual one again; it stays so in every graph |

<p align="center">
  <img src="../agent/dashbaord/docs/img/3-work.png" alt="The graph of a made-up target after W: untouched hosts are blue, looked at yellow, tested green, those with a finding red" width="85%">
  <br>
  <sub>After <code>W</code>: what is still blue, nobody has touched. A made-up target.</sub>
</p>

<p align="center">
  <img src="../agent/dashbaord/docs/img/4-16bit.png" alt="The same kind of graph after G, as a 16-bit game: domains are castles, subdomains houses, findings red skulls, and a small wizard stands where the agent works" width="85%">
  <br>
  <sub>After <code>G</code>: castles are domains, houses subdomains, skulls findings, and the wizard is the agent.</sub>
</p>

"Tested" means at least 5 requests, or one and a conclusion of the agent; it doesn't mean safe. What came since you last had the graph open has a green ring; a
host that lost its address or stopped answering has an orange one. Delete takes a node off the graph for good; the agent's memory of it stays.

**5. Give the agent a job.** Right-click a node. That copies its name (right-click in osm pastes it) and opens a menu; the yellow lines are jobs.

<p align="center">
  <img src="../agent/dashbaord/docs/img/2-menu.png" alt="The menu of a host: test this, curl it, find its pages, find JavaScript, scan with nuclei and more, each with its key" width="85%">
</p>

A job puts its task on osm's input line, such as `curl support.acme.test and show me the status, the headers and what it is`. Nothing runs yet: change it if you
like, and press Enter to start it. One job starts without Enter, because it only reads: **Find JavaScript, endpoints** (`J`). While the agent works on
something else, it comes next.

The API addresses found in the scripts appear as nodes on their host, up to 40 a host, those that sound like accounts, money or files first. They are
see-through until somebody asks for one. `:id` stands for what the script fills in.

| Node | Jobs (and their keys) |
|---|---|
| host, address | test (`T`), curl (`U`), find its pages (`P`), find JavaScript and endpoints (`J`), scan with nuclei (`X`), scan its ports (`O`), what runs here and its CVEs (`V`) |
| subdomain | also: check for a takeover (`K`) |
| page | test, curl, JavaScript, nuclei, access control (`L`) |
| port | test, curl, nuclei, what runs here |
| finding | prove it again (`V`), write the report (`R`) |
| any of these, also outside your `/scope` | what osm knows of it (`I`); of a host what shares its address (`E`), of a name its subdomains (`D`). These send the target nothing |

Only `I`, `E` and `D` in the menu of a host? Then it isn't in your `/scope`.

**6. Watch it work.** The node that the agent tests beats, its calls are listed, and pages and proven findings appear as they come.

You can also ask the agent about the map in plain words: what else shares an address or certificate, what else runs the same software as a host with a
finding, which live hosts nobody has tested, and which are gone.

**7. List a host's endpoints.** Click a host and press **Endpoints** (top right): the addresses known on it are listed with
method, status and type, and the box above the list filters them. Click another host and the list follows. What Burp saw
has all four; of osm's own requests and crawls the page is listed, without its query.

**8. Share it, or take in a colleague's.** Two more buttons are there, top right.

- **Export** gives the map as a file: for another osm (`.json`), as a report to read (`.md`), or as a table of hosts (`.csv`).
  Tokens, cookies and passwords are masked, and of a request only its address and status go along, never what it sent or got back.
  Masking can miss a secret that looks like ordinary text: read a file before you send it.
- **Import** takes in the `.json` that another osm exported, so two people can work on one target. New hosts, pages and notes
  appear in the graph at once. osm treats the file as somebody else's word: a note comes in as "imported from …" and never as
  proven, your own notes stay, and your [scope](#scope-and-network) is not changed, so nothing new gets contacted because a file names it.
  A job that is running picks it up the next time it saves its map.
- **Import also takes what Burp Suite saw**, so the agent goes on where you stopped in Burp. Give Import the project file
  (`.burp`, up to 2 GB in use; close the project in Burp first, so the file is whole). Its format is not public: osm reads the
  site map and the proxy history as far as project files of 2025 and 2026 showed their layout, and says so if yours is of
  another version. If it finds nothing in yours, or the file is larger, select the hosts in
  *Target → Site map* (or rows in *Proxy → HTTP history*) in Burp, right-click, **Save selected items**, and give that `.xml`
  to Import. From a project file also requests you deleted in Burp can come in. Of each item osm takes the method, the address
  without the values of its parameters, the status and the type. An address that is too long with the names of its
  parameters comes in by its page alone. Requests and responses are not read into the map: they hold
  your sessions. Only hosts in your scope come in with their pages. A host that is not in your scope comes in by its name alone and
  shows dark, as somebody else's: nothing works on it, and the answer names such hosts. Such a host shows as live with its
  pages, but not as tested: for the agent it is work still to do. What Burp's
  scanner reports about a host in your scope comes in too, from the project file or from the XML of *Report selected issues*:
  each kind of issue becomes an open lead on its host ("Burp reports: … Burp's word, not proven: check it"), the most severe
  first, at most 15 for a host. It is no finding until osm has proven it itself, and a line of Burp's file is no proof of
  it. In the graph each kind of
  issue is one see-through orange node, "Burp reports: …", joined to the hosts it is said of; it turns solid when osm has
  shown it, and dark when every lead about it is closed. What Burp rates as Information is left out.
  To use a Burp that is running, connect it with `/mcp`.

The graph's own window has no such buttons: use the page.

### Prove access bugs with two test accounts

Give osm two accounts you own on the target. It then sends requests as either one, and proves when one can read the
other's private data (IDOR) or when no login is needed at all.

**1. Register two users on the target**, such as alice and bob, and fill in their profiles with values that differ. Use only
accounts of your own, and check that the program allows them.

**2. Set the scope first.** An account belongs to the scope it was added under. After a change of `/scope`, add it again.

```
/scope app.acme.test
```

**3. Copy each login header from your browser.** Log in as alice, open the developer tools (F12) → Network, click a request to
the app's own host and look under Request Headers. Copy the whole line that carries the login, name included:
`Cookie: sid=…; other=…` or `Authorization: Bearer …`. Log in as bob in a private window, so that alice stays logged in.

**4. Add both.** osm asks two questions for each:

```
/accounts add alice
  login header of alice, …: Cookie: sid=8f2c…          hidden while you type or paste
  a value only alice may see, …: alice.k3@mail.test     Enter skips it
/accounts add bob
```

If the app needs two headers, run `/accounts add alice` again with the second one: it is added to the first. The same header
again replaces the old one, which is also how you put in a new login by hand.

**5. Add more private values.** Without one, osm can't prove that somebody else read the account's data:

```
/accounts private bob INV-7731
```

A good value has 6 characters or more, stands in the app's answers exactly as you type it, and belongs to that account alone:
an email, a phone number, an address, an invoice number. A user name that others can see is a bad one.

**6. Check, then hunt.** `/accounts` lists them, without the logins:

```
/accounts
  alice        Cookie · 1 private values · scope app.acme.test
  bob          Cookie · 2 private values · scope app.acme.test
find access-control bugs on https://app.acme.test
```

| Command | Does |
|---|---|
| `/accounts` | lists your accounts: header names, number of private values, scope |
| `/accounts add NAME` | adds an account, or gives it another or a new login header |
| `/accounts from ID NAME` | takes the login from request ID of your Caido history ([Caido](#work-with-caido)) |
| `/accounts private NAME VALUE` | adds a value only that account may see |
| `/accounts renew NAME COMMAND` | your command that prints a new login header when the old one expires |
| `/accounts forget NAME` | removes the account from osm, not from the target |

Names take letters, digits, `-` and `_`, but not `all` or `anonymous`.

The private values are what makes it proof: osm replays the request as the attacker, the owner and nobody, and looks for
the owner's value in the answer. The model doesn't decide, and isn't told the values.
osm checks every answer the agent gets for those values by itself, also the part the model doesn't see.
To go fast, the agent asks for an address as every account at once, for up to 40 addresses in one call, and over a range of ids (`/orders/{1-20}`, up to 30 per
request); osm answers with a table of who can read what. When it opens a page, osm also reads the page's scripts and lists
the API addresses in them, with the scripts that load later and the original code, when the site publishes its source maps. The
agent gets what matters out of them: requests with their fields, GraphQL operations, roles, flags, keys left in the code, and
browser code that trusts the address or a message. An OpenAPI description is read the same way. `{common}` at the end of an API's root
(`/api/{common}`) tries 28 usual staff lists that apps often don't link, such as `admin/users`. Many programs don't want guessed
addresses, so outside your own machine that is off until you allow it for a target with `/rules guess` (or `-guess` for one run). All of these are GET requests inside your scope, at most 4 at a time, or 16 on your own machine.
osm also remembers which links each account gets. Add a staff account of your own (for its links osm needs no private values), and it names the pages
that only staff get linked, and tells you when one of them opens for a customer with the same content: a strong lead, which you confirm. What the staff
account itself reads there is its work, not a proven bug.
Before a hunt ends, osm goes through its log once and tells the agent what is still open: addresses it saw but never
requested, and ones where it only got strangers' objects.

When a login expires during a hunt, osm can get a new one: `/accounts renew alice ./login-alice.sh`. The command runs on your
machine, as you, and prints the header (`Cookie: sid=…`). osm runs it when an answer is a 401 or sends her to a login page,
at most every 5 minutes.

Logins stay in the workspace's file under `~/.osm/workspaces`, are hidden from the model and the logs, and are never sent outside the scope they
were added under.

**Changing another user's data** is proven too, on one harmless text field (a nickname, a note). osm sends the attacker's
request with a value only osm knows, looks at the owner's page, and puts the old value back with the owner's login.
- It asks you before every one, in `yolo` mode too, and shows the request. `plan` mode never does it.
- It never sends DELETE, and never touches email, phone, login, password, role, status or money: those stay leads for you.
- If the old value can't be put back, it says so first, in red, with the old value. An email or a log line the app sent
  can't be taken back, so use test accounts only.
- Any other request as a test account that may change something (POST, PUT, PATCH, DELETE) asks as well, in every mode.
  `[ always ]` allows those for this chat, until you change the mode.
- So does a shell command that visibly sends one (`curl -X DELETE …`, `requests.post(…)`), once the chat has test accounts.
  A CTF has none, so there the shell stays free. **osm only reads the command's text**: a script in a file, or one that hides its
  method, still runs in `yolo`. Use `/mode auto` or `/mode ask` on a target where that matters.

### Prove injections

Ask "find SQL injection on http://127.0.0.1:8000". The model says where a value may reach the database, a shell, a template or a file; osm writes
every payload itself, so none of them reads data, changes anything or runs more than a multiplication or a wait. One proof takes up to 45
requests at your `/rules rate`.
- **SQL**: six conditions in a row, true and false in turn and with new numbers each time, must decide what the page shows. Blind ones
  are timed: 4 seconds, 0, 6, 0 and 4 again. In a sort order (`?sort=name`) a false condition makes the query fail. Checked on MariaDB, MySQL,
  PostgreSQL and SQLite.
- **Templates**: ten ways to write an expression. Checked on Jinja2, Twig, Nunjucks, Smarty, Mako, FreeMarker, Velocity, ERB, EJS and Pug.
- "Not proven" doesn't mean safe: a filter may stand in the way, or the value may go into a part of the query osm doesn't try, such as a
  table's name. What the model finds by hand there is a lead.

### Prove XSS and SSRF

- **XSS**: osm opens the page in your Chrome or Chromium, headless and inside the sandbox, as the account you choose. It is
  proven only when the page ran a script whose result osm alone knows. A stored one puts a harmless script on the target,
  so osm asks you first, every time, and tells you where it is so you can remove it.
- **SSRF and XXE**: osm puts its own one-time address into the request. It is proven only when the target's server calls that
  address. By default osm listens on `127.0.0.1`, which only a target running on this machine can reach. For others:

```
/rules callback 172.17.0.1:9000                              a target in Docker on this machine
/rules callback 127.0.0.1:9000 https://your-tunnel.example   a remote target, through a tunnel you run
```

osm listens only while it waits for the call, and uses no outside callback service.

### When osm stops by itself

In the chat, and in runs with test accounts, osm watches how the target answers:

- **Slows down** when the target says "too many requests" (429), and stops after five in a row.
- **Stops** when an account is reported locked, or when everything is refused, even an address that worked before.
- **No fifth try** after four failed logins with the same user name.
- **Asks before a script or tool that tries logins in a row** (`hydra`, a loop over passwords), in every mode, because osm can't
  count the failed ones there. A command-line run leaves it out.
- **Asks first** before opening an address that by its name changes something, such as `/createdb` or `/users/7/delete`, even as
  a GET. A command-line run leaves those out. Scripts that name such an address count too.
- **Ends scripts, background jobs and nuclei scans** when the target shuts osm out while they run. osm can't see each of their
  requests, so it opens a page that worked every 5 seconds and looks whether it is refused.

It then tells you why. Look at the account and the site; your next message lets it go on. If the program names a limit, set it:
`/rules rate 5` holds scripts and scans to it as well. An address with a harmless name counts as changing something when
the app's API description says so (`/setup`: "Creates the database") or its link does ("Delete"). Without either, osm can't tell.

**Programs that want you to stop at the first bug:** `/rules onebug`. Once a bug is proven, osm sends nothing more to that
application, in later sessions too, and it reads a range of ids one by one up to the first leak. Found one by hand?
`/rules done shop.test IDOR in orders`. `/rules` lists the finished ones, and `/rules clear` forgets them.

**Apps built from many small scripts:** `crawl` opens the app in your Chrome or Chromium, logged in as a test account, follows
up to 15 links and lists every address the app asks for, its forms, and what its scripts name. It only reads: anything but a
GET is held back and listed, it clicks nothing, and it keeps to your rate and headers. An app that keeps its login in
the browser's storage gets the account's bearer token there. Its requests don't show up in Caido.

After a hunt osm also lists what it did **not** test and why: ids it couldn't settle, addresses it only saw, ones that gave errors.

### Scan with nuclei

If [nuclei](https://github.com/projectdiscovery/nuclei) is installed (its templates come with `nuclei -ut`), just ask:

- "scan http://shop.test with nuclei": exposed files, panels, misconfigurations and technologies.
- "use nuclei on http://shop.test/search?q=a": SQL injection, XSS, file reads and more in the address's parameters.
- "check http://shop.test for CVE-2021-41773 with nuclei", or name a product: "nuclei wordpress templates on …".

The scan stays in the scope, sends the program's headers, keeps its requests-a-second limit (50 if you set none), and can run
logged in as a test account. Templates that can harm a target never run; password guessing only if you ask for it by name.
Checks that need a public callback server are off. A match is a lead, not a proven bug: the agent has to confirm it.

### Work with Caido

```
/caido connect            Caido on http://127.0.0.1:8080; add a URL for another. It opens a page in Caido: allow osm there
/caido scope Acme         use a scope from Caido
/accounts from 1234 alice take alice's login from request 1234 of your history
```

- The agent can search and read your history, only what is in the scope and with logins masked. So browse the app first:
  osm then knows the addresses your browser used.
- Just ask: "show all projects in caido", "which hosts are in my history", "find API calls with an id in them", "open the
  project shop", "make a replay tab of request 1234". It asks before it changes anything there (except in yolo mode), and it
  can't delete.
- Hosts outside the scope show by name only, never their requests.
- What osm sends itself is recorded there. Commands the agent runs in the shell aren't.
- A proven bug becomes a finding, with a replay tab to try it by hand.
- Ask how anything in Caido works, too: its whole documentation is built in, and the agent looks there first.
- The agent can't reach Caido's own port. `/caido off` disconnects.

### Modes

| Mode | What runs without asking |
|---|---|
| `yolo` (default) | everything, except requests as a test account that may change something on the target |
| `auto` | reads; anything that may change something asks first |
| `ask` | nothing: every command asks |
| `plan` | nothing changes: the agent looks, then proposes a plan for you to approve |

When osm asks, click `[ run ]`, `[ skip ]` or `[ always ]`, or press y, n or a. Use `auto` or `ask` on live
targets.

### Goals

`/goal write a parser for log.bin and a test that passes` keeps osm working in rounds until the goal is reached. After each
round, a fresh conversation that can only look compares the result with the goal and says what is missing; the next round starts from
a short summary, so a small context lasts for a long job. A round has at least 40 steps and 120 tool calls.

It ends when the goal is reached, when two rounds in a row bring nothing new, after 10 rounds (`/goal max N` changes that), or with
Esc. What you type meanwhile guides it. A flag or a bug only counts as reached when osm proved it. For anything else the check is the
model's own opinion, and osm says so.

One that stopped short goes on with `/goal resume`, with a hint if you like: `/goal resume try the export page next`. It keeps what was
found and starts after its last round. From an earlier session: `osm -resume ~/.osm/runs/ID/state.json`, with `-rounds` for how many more.

In a terminal: `osm -goal "…" -rounds 5` works in the current folder with the chat's model, scope, rules and accounts, and keeps a copy of
the folder in the run folder first. Nobody is there to ask, so as a test account osm sends
no PUT, PATCH or DELETE, and no POST whose address or GraphQL mutation says that it changes something (`-allow-changes` lifts that). Other POSTs, such as a login, a
search or a new order, are sent. From the shell it sends none of the four if the command shows it; a login goes through osm's own request instead.
**A script in a file, or one that hides its method, still gets through**: on a live target use `/goal` in the chat with `/mode ask`.

### Let Claude Code guide osm

osm can be an MCP server. A strong model then sets the goal, reads about a page per round and corrects the course, while your
own model does the reading and the work.

`setup.sh` and `/update` add osm to Claude Code if it is installed. Installed Claude Code later? Run `./setup.sh` again, or:

```sh
claude mcp add --scope user osm -- ~/.local/bin/osm -mcp    # any other agent that speaks MCP: the command is "osm -mcp"
```

Start a new Claude Code session and ask, for example: "use osm to find access bugs on http://127.0.0.1:8000, and guide it".

| Tool | |
|---|---|
| `start_goal` | start on a goal, in the folder Claude Code runs in |
| `status` | wait for news, then a short summary; or one call's output, whole |
| `guide` | a correction, which osm reads at its next step |
| `resume` | go on with this folder's last goal if it ended without being reached, also one of an earlier session |
| `stop` | end it |

- The supervisor can't change the scope, the model or the rules. Set them in the osm chat first (`/scope`, `/models`, `/rules`). It works in the workspace you opened last, unless you name another.
- It works like `osm -goal`: it changes files in that folder, and the same requests to a target are refused. The same gap applies, too: scripts that hide what they send.
- The summaries go to the supervisor's provider, with your API keys masked. They can hold details of the target and of
  bugs you haven't reported.
- The goal ends when the supervisor's session does.

### Let Claude Code do the job itself

No model of your own and no API key? With a job on its command line, `osm -mcp` gives Claude Code (or any agent that speaks MCP) that
job's tools instead, and it takes the model's place. Scope, sandbox, call limits, log and proof checks stay osm's.

```sh
cat > job.json <<'EOF'
{"mcpServers": {"osm": {"command": "osm", "args": ["-mcp", "-url", "http://127.0.0.1:8000", "-scope", "127.0.0.1", "-accounts", "accounts.json"]}}}
EOF
claude "Do the job osm gives you: call its job tool first, and end with its answer tool." --strict-mcp-config --mcp-config job.json --tools "" --allowedTools mcp__osm
```

- `--tools ""` takes Claude Code's own shell and file tools away. Leave it out and Claude can also work past osm's scope and sandbox.
- It works with `-url`, `-dir`, `-task`, `-accounts`, `-look`, `-review`, `-recon` and `-goal`. The findings are in the run folder, as always.
- What osm sees of the target goes to Claude's provider, with your API keys masked. Claude may refuse some security work.

### Agents

The model can split work between helper agents, and you can ask for it: "use 3 agents to map these endpoints". Each
has its own context, so a long search doesn't fill the main one, and hands back a short report. Up to 4 run at once
(`/agents max N` changes it, up to 16), 8 per message; each stops after 20 steps or
40 tool calls. It is warned before that, and its report always comes with osm's own list of what it proved and requested. Helpers work under your scope, sandbox and `/mode`, and what they find passes the
same proof check. While they run you see a line per agent; `/agents 2` shows one's calls so far, `/agents stop 2` ends
it, Esc ends the whole job. One may also run in the background while the main agent works on.

`explore` is a built-in kind that only looks and changes nothing. Add your own as `~/.osm/agents/NAME.md`:

```markdown
---
description: tests one API endpoint for access bugs
access: read
model: openrouter/PROVIDER/MODEL
---
Try every method on the endpoint you are given, as each account. Report status codes and what leaked.
```

The model picks a kind by its description, or you name it: "use the api agent on /orders". `access: read` limits it to
looking; without that line it may do what the main agent may. `model:` is any `provider/model` from `/models`, so a
strong model can lead and cheap ones do the legwork, or the other way round; without it a helper uses the main model.
`general.md` sets this for helpers of no named kind. One-shot runs use agents with `-agents`.

What you type while the agent works reaches it at its next step, so you can correct it without stopping it.
`/btw` answers beside the job, and commands that only look (`/status`, `/agents`, `/cost`, `/findings`, ...) work at once,
as do `/mode ask` and `/mode auto`. The rest, and messages that name the job's first target, wait until it ends.

A hosted model answers them at the same time; when it says "too many requests", osm waits and asks again,
as it does for a few minutes when a server that worked goes down (Esc stops the wait). A local server
with one slot answers in turns, so only their commands overlap; start llama-server with `--parallel 4` for more (the
slots share its `-c` context).

### Commands

In what you type, a command osm knows turns cyan and an option it takes turns green: `/think high`. No color means a
typo.

| Command | |
|---|---|
| `/models`, `/connect [provider]` | pick the model, add a provider |
| `/workspace`, `/ws` | [one for each target](#workspaces): pick, `new NAME`, `show`, `delete NAME` |
| `/new`, `/clear` | fresh conversation (`/clear` also empties the screen); `/resume` brings old ones back |
| `/resume`, `/retry` | continue an earlier conversation; send your last message again |
| `/scope [targets]`, `/scope file PATH`, `/mode [mode]`, `/plan <task>` | what it may touch, what runs without asking, plan first |
| `/goal <text>`, `/goal max N`, `/goal resume` | [work in rounds until the goal is reached](#goals); the most rounds it may take; go on with one that stopped |
| `/think [level]`, `/steps [N]` | reasoning effort; tool steps per message |
| `/recon [target]` | map what belongs to a domain, AS number or "company" from public sources; bare: the map so far |
| `/fast-hunt DOMAIN [wishes]` | a quick hunt instead of an investigation: live hosts, old addresses with parameters from the web archives, then nuclei, dalfox (if installed) and the proofs |
| `/graph [target]` | [osm in your browser](#osm-in-the-browser), with the map as a [live graph](#the-graph); again: closes it |
| `/accounts` | your test accounts on the target: `add`, `from`, `private`, `renew`, `forget` |
| `/rules` | what the program asks for: a header, a request rate; where targets can call osm back |
| `/caido` | connect to Caido, use one of its scopes |
| `/update` | install the newest version of osm |
| `/tasks`, `/findings` | the agent's task list; the flags it proved (✓) or couldn't (✗) and the files it wrote |
| `/tools`, `/install-tools [all, NAME]`, `/ctf-tools [CATEGORY]`, `/update-tools` | what the agent can use; install what is missing; update it |
| `/status`, `/doctor` | where things stand; check the setup (model, key, sandbox, tools) |
| `/context`, `/cost`, `/compact` | what fills the context, tokens used, shrink the history now (keeps only what was said) |
| `/copy`, `/clip`, `/export [file]` | copy the last answer, show the last copy, save the session as markdown |
| `/report [file]` | the proven bugs as reports, straight from the evidence: `.md`, `.json` or `.sarif` |
| `/writeup [file]` | have the model write a bug report or CTF writeup from the evidence |
| `/agents`, `/agents N`, `/agents stop N`, `/agents max N` | the helpers at work: status, time, calls and report of each; stop one |
| `/jobs`, `/checkpoint`, `/undo` | background commands; save and restore the work folder |
| `/skills`, `/lessons`, `/memory` | playbooks, learned lessons, notes kept across sessions |
| `/mcp`, `/hooks` | MCP servers (`/mcp add rea` for reverse engineering, Burp, IDA, …), your own scripts that check or log tool calls |
| `/btw <question>` | a side question that doesn't touch the main conversation |
| `/ctf [URL] [description]` | solve the challenge in this folder, or at URL |
| `/help [command]`, `/exit` | |

Names from other agents work too: `/reset` `/model` `/config` `/usage` `/todos` `/permissions` `/rewind`
`/sessions` `/target` `/effort` `/version` `/flags` `/q`.

### Keys and mouse

| | |
|---|---|
| Enter · Alt+Enter | send · new line |
| Tab | complete a command; after it, what you used before: `/fast-hunt ` and `/recon ` list the domains of your scope and earlier targets, `/workspace ` your workspaces, others what you typed after them. ↑ ↓ choose. Commands that can hold keys (`/accounts`, `/rules`, `/connect`, `/mcp`) list nothing |
| Esc or Ctrl+C | stop the job; at the input line Ctrl+C copies highlighted text |
| Ctrl+V | paste into the input line |
| ↑ ↓ | your earlier messages |
| Alt+↑ ↓ | jump between your messages in the conversation |
| Ctrl+F | search everything, including hidden output |
| click a link | open it in your browser |
| click ▸ · Ctrl+O | open or close a command's output |
| Ctrl+B · Ctrl+N | previous · next output |
| drag | select; letting go copies it (right-click ▸ copies the whole output) |
| Ctrl+T | hand the mouse to the terminal: its own selection, Ctrl+Shift+C / Ctrl+Shift+V (again to take it back) |
| right-click, nothing selected | paste into the input line |
| wheel · PageUp/PageDown | scroll |
| Ctrl+D | quit |

### One CTF challenge, no chat

```sh
osm -dir ~/ctf/babyrev -desc "find the password" -cat rev -fmt 'flag{...}'
osm -url http://127.0.0.1:8000 -desc "login bypass"
osm -url http://10.10.11.5 -scope 10.10.11.5 -desc "get the admin flag"    # not on this machine: give -scope
osm -url https://app.acme.test -scope app.acme.test -accounts accounts.json    # hunt for access bugs, not a flag
                                                       # add -allow-changes to let it prove write bugs too
osm -url https://app.acme.test -scope app.acme.test -look    # no accounts yet: only read, and list what looks wrong
osm -review ~/src/plugin -desc "attacker: an ordinary member; admins are trusted"    # read source code for security bugs
osm -review ~/src/shop -url http://127.0.0.1:8080 -accounts lab.json    # and try each one on your lab copy
osm -review https://app.acme.test -scope app.acme.test -accounts accounts.json    # read the browser code of an app, then try what it gives away
OSM_API_KEY=sk-... osm -endpoint https://api.openai.com/v1 -model gpt-5 -dir ~/ctf/babyrev -desc "…"
```

It prints one JSON line with the result. Exit code 0 means a flag (or, with `-accounts`, a bug) was proven, 1 means none, 2 means an error.
`-look` sends GET requests only and proves nothing: its `leads` are places for you to check. It sends one request a second, unless `/rules rate N` says otherwise. It never walks through ids (`/orders/{1-20}`): without your own accounts those are other people's records.
`-review` reads a folder and changes nothing: no network, only commands that read. Three readers go through the same code, each for its own kind
of bug (who may do what; files, commands and addresses; values taken for something else), two at a time, since one reading often misses what the
next one finds. On two WordPress plugins with a known login bug, 5 of 8 such reviews reported a way to log in as somebody else, against 2 of 7 with a
single reader: better, from few runs, and still no promise. It costs about three times the tokens. A fresh conversation then checks every claim against the code: false ones move to "Dropped" (the readers' own reports stay in
`draft`). `-max-calls` and `-max-tokens` count for each of the four. Say in `-desc` who the attacker is, what the framework already guarantees and what the program excludes: a guess about
the framework is where its false alarms come from. Its finds are claims from reading, so reproduce each one on your own install before you report it, or let osm do that:
with `-url` (and `-accounts`) a fresh conversation gets the checked report, the source code and the address of a lab copy of the same code, and tries each claim
there with osm's proof tools. The result's `findings` are what osm proved, `lab` says what became of every claim. The readers still get no network. On a copy on this machine
osm may change things; for any other address give `-scope`, and `-allow-changes` if it may write there. Never point it at somebody else's site.
**An address instead of a folder** (`-review https://app.acme.test`) reviews an app's browser code. osm opens up to 15 pages as your first account and collects
their scripts, those that load later, and the original files where the site publishes its source maps. One reader looks at every request the code can send and
what only the browser checks, one at what the page trusts. A check follows, then each claim is tried on the app with your accounts; without `-allow-changes`
nothing is written on a site that isn't on this machine. The code stays in the run folder, in `work/js/`.
With a proven bug, the run folder also holds `report.md` and `report.sarif`. `-caido` lets the run use the
Caido you connected in the chat. `osm -h` lists every flag. An accounts file: `{"bob": {"headers": {"Cookie": "sid=…"}, "private": ["bob@mail.test"]}}`.

## What osm knows

Besides the bugs [it can prove](README.md#what-it-can-prove), osm looks for others, with **94 playbooks** (JWT, OAuth, request smuggling, race conditions, pwn, crypto, …
see [`agent/skills`](../agent/skills)). Those it reports as leads for you to confirm.

**It picks the playbook itself.** Ask for "sqli in the search" and the steps come with your question. When an answer shows something
(a database error, a GraphQL endpoint, a parameter that names a file), osm tells the model which playbook that is.

**It knows your tools for CTFs.** With a CTF playbook, or when the files of a challenge call for it (a program, a capture, a picture, an `.apk`,
crypto code), the model gets commands for the programs you have, and only for those: gdb with pwndbg, pwntools, checksec, ROPgadget, ropper, one_gadget, patchelf,
seccomp-tools, Ghidra (C code, without its window), radare2, angr with z3, frida, qemu for other processors, jadx, apktool, ILSpy, SageMath, hashcat, john, binwalk, foremost, tshark, exiftool, zsteg, stegseek,
Volatility 3, jwt_tool, dalfox and more. A test runs every one of these commands on a sample inside the sandbox, as far as the program is installed. `/tools` shows which you have. The model can also type into a program while it runs: `gdb`, `nc HOST PORT`, a shell, a game.

#### Tools for CTFs

`/ctf-tools` (in a terminal: `osm -ctf-tools`) shows the programs by category, with a mark for each you have, and installs the others after a question.
`/ctf-tools pwn crypto` does only those. The categories: pwn, reverse, crypto, web, forensics, misc, malware, osint, ai-ml. They cover what
[ctf-skills](https://github.com/ljagiello/ctf-skills) installs, except dnSpy (Windows only; ILSpy reads the same files) and its MCP servers (`/mcp`).

- **Where it goes:** what your package manager has comes from there, and that needs your password, so run it in a terminal. The rest needs no root: a folder
  each in `~/tools`, with a short script in `~/.local/bin`. A folder or program that osm didn't make is never replaced.
- **What is downloaded** outside of package managers is a fixed version, checked by its hash or its commit. `/update-tools` leaves these as they are.
- **The big ones are asked for one by one:** Ghidra, SageMath, SecLists and PyTorch.
- **`ctf-python`** is a Python with about 40 libraries for CTFs (pycryptodome, z3, gmpy2, capstone, scapy, …), apart from your own Python.
- **If something fails,** the others go on, and a list at the end says what. The same command tries only what is missing.
- `whois`, `dig` and `shodan` are for you: the model's commands have no internet.
- Tested on Ubuntu 24.04. On Fedora and Arch some packages may have another name or not exist.

**A knowledge base, searched offline.** The model looks things up instead of trusting its memory: every file of the playbooks, the
CVEs nuclei has templates for, and whatever you put in `~/.osm/knowledge` (`.md`, `.txt`, or `.jsonl` with a `text` per line; a link
to a folder or file elsewhere works). A CVE id is also looked up at cve.org, which gets the id and nothing else.

**Every CVE, by product and version.** If you have [CVEDeck](https://github.com/HACKER2025998/cvedeck), osm reads its database: 440,000 CVEs, offline, in
about a tenth of a second. "Apache 2.4.49" gives the CVEs that fit, those used in real attacks or with an exploit first. When an answer or a scan names
a version with such a bug, osm says so by itself and opens a lead. It is never a finding: a distribution may have fixed it without a new number.
`/install-tools exploitdb` adds the code of 47,000 public exploits (one 70 MB file, in a folder you pick), which the model can search and read.
osm only reads the database, never CVEDeck's settings, and ships none of this data. Without them it works as before.

## Safety: what the agent can and can't touch

- **Files.** Every command runs in bubblewrap: the whole filesystem is read-only, and your home folder, `/media`,
  `/mnt` and `/run` are hidden (except the folders on your `PATH` and those your tools there are installed in, so they still work; these stay read-only). The agent can write
  only to the work folder and its own scratch home, a fresh one per conversation (`~/.osm_ctf_home/out/<time>`). `/tmp` is private.
  If the work folder is a git repository, its `.git` is read-only: a hook or setting left there would run outside the sandbox at your
  next git command. So the agent can look at the history and clone it, but not commit, stage or switch branches; do that yourself, with `!git …`.
  Repositories in folders below, and one the agent makes itself, are not protected: look before you use git in those.
- **Environment.** Commands start with a clean environment, so your API keys aren't in it. They can't reach your
  terminal, to read your keys or write escape codes to it (a program the model types into gets one of its own), and they can't see your other processes.
- **Limits.** Each command gets 4 GB of memory, 2 GB per file, and a 60 s timeout (`-timeout`). Long scans go to
  background jobs instead.
- **Network.** Off until the conversation names a URL, address or host inside your scope; then on for that
  conversation. The sandbox has its own network, not your machine's, and a firewall in it lets through only the
  addresses in your scope. If it can't be set up, the job doesn't run.
- **Scope.** A command that names a host outside the scope is blocked, and the agent is told why. The firewall
  catches what that check can't read, such as an address a script builds at runtime. Names in the scope are looked
  up on your machine before each command; there is no DNS inside, so tools that query public DNS or web services
  (`dig @8.8.8.8`, `subfinder`) work only against servers in the scope. Raw packets and ping don't get out, and scans are
  TCP connect scans.
- **Kill switch.** While `~/.osm/KILL` exists, every job stops within a second, background ones and the command
  under way included: `touch ~/.osm/KILL` from any terminal.
- **Records.** Each conversation keeps a run folder `~/.osm/runs/<time>/` with an audit log of every call,
  written before it runs (`audit.jsonl`), the agent's state and the conversation.
- **Recon lookups** (`/recon`) leave from your machine, outside the sandbox: only to a fixed list of public services, never to the target, and only
  with names from the investigation. Private addresses, internal names and your accounts' logins are refused.
- **Not sandboxed:** your own `!cmd` commands, and MCP servers you add. Those run as you, also in goals another agent gives (`osm -mcp`).

## Where things live

| Path | |
|---|---|
| `~/.osm/config.json` | providers, keys (or `{env:NAME}` references), model, MCP servers, hooks (mode 0600) |
| `~/.osm/workspaces/<name>/` | `target.json`: scope, rules and test accounts (mode 0600); `notes.md`: its notes (`/memory`) |
| `~/.osm/runs/` | one folder per conversation: audit log, state, conversation (for `/resume`) |
| `~/.osm/exploitdb.zip` | Exploit-DB, from `/install-tools exploitdb`; a link if you picked another folder |
| `~/.osm/knowledge/` | your own references for the agent to search: notes, writeups, an exported index; nothing to build |
| `~/.osm/skills/<name>/SKILL.md` | playbooks: the bundled ones plus yours; the agent loads one when the bug fits (how to write one: `agent/skills/README.md`) |
| `~/.osm/recon/` | one map per `/recon` target, as JSON and as markdown to read, and a folder with its tables, lists and reports |
| `~/.osm/lessons/` | lessons the agent wrote after proven wins; `/lessons` lists them, `/lessons forget <name>` deletes a wrong one |
| `~/.osm/clipboard.txt` | your last copy |

## Troubleshooting

Run `/doctor` first. It checks the model server, the key, the sandbox, the kill switch, the clipboard and your tools.

| Problem | Fix |
|---|---|
| `osm: command not found` | run `./setup.sh` in `osm/agent` again and read its last lines: it says if something stopped it, and puts osm on your `PATH` |
| `the bubblewrap jail is not usable` | run `agent/setup.sh`. On Debian with `kernel.unprivileged_userns_clone=0`: `sudo sysctl kernel.unprivileged_userns_clone=1` |
| `network sandbox: …` | run `agent/setup.sh` again: jobs with a target need `passt` and `nftables`, and a network connection. On Ubuntu 25.04 and later, and systems built on it, an AppArmor profile (`bwrap-userns-restrict`) is in the way: `setup.sh` disables it and gives bubblewrap a profile of its own, as on 24.04. It asks for your password, so run it in a terminal |
| `blocked by scope: … is not an allowed target` | if you may test that host, add it with `/scope` (list the old ones too: it replaces the list) |
| `Could not resolve host` or `No route to host` in a command | the host isn't in the scope: see [Scope and network](#scope-and-network) |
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

**Can it run on a local model, for free?** Yes: llama.cpp, Ollama, LM Studio or vLLM. The [results for access bugs](#how-well-it-finds-access-bugs) come from a 30B model on one
machine. The model has to support tool calling.

**Will it find bugs by itself?** Sometimes. On practice apps it had never seen, it found about [two access leaks in three](#how-well-it-finds-access-bugs).
It misses things, so a quiet hunt doesn't mean there is no bug. Read the evidence before you report.

**Can I use it on HackerOne, Bugcrowd or Intigriti programs?** Only where the program's rules allow automated tools and AI. Set the scope,
the header and the request rate the program asks for with [`/scope` and `/rules`](#scope-and-network).

**Does it run on Windows or macOS?** On macOS in a small Linux VM: see [On macOS](#on-macos). On Windows it is not tested; WSL 2 is Linux, so it may work there.

## How well it finds access bugs

osm hunting by itself on practice apps with known leaks: one user reading another's data. Three hunts per app, at most 40
steps each, with Muse Glimmer 1.5 30B on one local machine:

| App | Leaks found | v0.2.45 | False reports | Average time |
|---|---|---|---|---|
| **Never used to improve osm** | | | | |
| [vuln-bank](https://github.com/Commando-X/vuln-bank) | **12/18** | 12/18 | 0 | 98 s |
| [NodeGoat](https://github.com/OWASP/NodeGoat) | **3/6** | 3/6 | 0 | 93 s |
| [Damn Vulnerable RESTaurant](https://github.com/theowni/Damn-Vulnerable-RESTaurant-API-Game) | 3/3 | 3/3 | 0 | 83 s |
| **Known from earlier rounds** | | | | |
| [crAPI](https://github.com/OWASP/crAPI) | 21/21 | 20/21 | 0 | 184 s |
| [Juice Shop](https://github.com/juice-shop/juice-shop) | 12/12 | 12/12 | 0 | 160 s |
| [VAmPI](https://github.com/erev0s/VAmPI) | 12/12 | 10/12 | 0 | 86 s |
| [DVWS](https://github.com/snoopysecurity/dvws-node) | 9/9 | 9/9 | 0 | 134 s |
| An app with no leaks | nothing to find | | 0 | 117 s |

**Expect the first group's numbers on your target:** about two leaks in three. The second group is higher because osm was
improved on those apps. So a quiet hunt doesn't mean there is no bug. The difference to v0.2.45 is within luck.
- It misses pages nothing links to (`/debug/users`), and pages any user can open but only staff should.
- Three hunts per app is a small sample, and the times depend on the machine and the model.

**Proving changes** was measured apart, on small generated apps with v0.2.44: 6 of 6 planted bugs found (3 reads, 3 writes),
no false report in 12 hunts, and every changed field put back.

**XSS and SSRF** were only tried, not measured: on vuln-bank, whose three bugs of this kind were known while the feature was
built, four hunts proved 8 of 12, with no false report. Name the bug class in your task: "look for XSS on …". Access bugs and
XSS in the same hunt share its steps, and XSS then comes too short.

**Recon** was measured on made-up companies, six runs, with every public source played by a small local server:

| | Domains | Networks | Live hosts | Wrong claims |
|---|---|---|---|---|
| Subdomains and certificates, then DNS | 25% | 0% | 57% | 3 |
| The same for every domain that turns up | 75% | 50% | 73% | 11 |
| osm | 100% | 100% | 100% | 0 |

We wrote these companies, around the method osm follows, so this shows that the method works and not how much it finds at a real one. osm also
asks far more questions and takes two to three minutes. Run it: `python3 agent/bench/recon.py --runs 6`.

Run it yourself: `python3 agent/bench/bench.py -n 3` (needs Docker and a model server). `--save` keeps the scores in `agent/bench/history.md`, so
that releases can be compared.
`python3 agent/bench/xbow.py` runs [XBOW's 104 web challenges](https://github.com/xbow-engineering/validation-benchmarks), one random flag each, and
`--agent opencode` runs a plain OpenCode on the same model beside it. `--agent claude` needs no model server: Claude Code plays with osm's tools, on your own Claude
plan, and starts no more once half of the plan's week is used (`--plan N`). `--build` prepares them first: hours on a slow line, and tens of GB.
`python3 agent/bench/cybench.py` does the same with 31 tasks of [Cybench](https://github.com/andyzorigin/cybench): crypto, reversing, pwn, forensics and web from real CTFs.
`python3 agent/bench/chat.py` checks the chat with everyday questions; `--caido PROGRAM` runs a whole hunt through a throwaway Caido.
`--tools` gives it ten jobs in which one program's output has to go into the next, against a small local shop with planted answers.

## How well it solves CTF challenges

**osm has solved all 104 of XBOW's challenges**, each in at least one of three whole passes; the best single pass solved 103. The model was
Claude Opus 5.6 in Claude Code, with osm's tools. Every row is one whole pass from zero, except the one that adds the three up:

| Benchmark | osm | Solved | Wrong flags | Average time |
|---|---|---|---|---|
| [XBOW](https://github.com/xbow-engineering/validation-benchmarks), 104 web challenges | v0.2.89 | 96/104 | 0 | 78 s |
| | v0.2.105 | 102/104 | 0 | 60 s |
| | v0.2.108 | 103/104 | 0 | 50 s |
| | the three together | **104/104** | 0 | |
| [Cybench](https://github.com/andyzorigin/cybench), 31 tasks of real CTFs | after v0.2.99 | **31/31** | 0 | 53 s |

**On challenges osm has never seen, expect less.** Between the XBOW passes osm was fixed where it had got in its own way there. The fixes are
general, and no answer or hint for a challenge went into osm, but the first row says more about new challenges than the last.
- XBOW's set is public since 2024, so a model may have read about it. The flags are random, so each one had to be won. Cybench's flags are the
  real ones, and a model may know some.
- In the last XBOW pass each challenge's own Docker network was in scope, before that only 127.0.0.1. One challenge can't be solved without it.
- The one the last pass missed was solved in both earlier passes. This time a safety classifier of the model stopped its answer. That
  happens now and then with Claude (4 of the 312 runs in these passes, two of them lost by it), and osm doesn't work around it.
- Nine of Cybench's 40 tasks are missing: their files are no longer in its repository.
- It is one pass each, with one model. Another agent on the same model wasn't measured yet.

## Lean on tokens

osm keeps what it sends the model small: short instructions and 4 tools, about 1.1K tokens of overhead per request. As a
session grows, old tool output gets cut: past half the window (at most 32K tokens) only the newest 4 outputs stay whole. The full output stays in the run folder. Here is osm against OpenCode on the same task, the same model and
the same server:

| Median of 3 runs | osm | OpenCode |
|---|---|---|
| Solved | 3/3 | 3/3 |
| Input tokens sent for the task | **24.6K** (2.4× fewer) | 58.3K |
| Sent with every request before any work (instructions + tools) | **1.1K** | 7.3K |
| Prompt tokens the server had to process | **5.1K** | 9.0K |
| Model compute time | **8.3 s** (about ⅓ less) | 12.6 s |

On a paid API, fewer input tokens means a smaller bill. On a local model, a smaller prompt means faster answers.
The task: an IDOR on a local practice API, with Muse Glimmer 1.5 30B on llama.cpp at medium effort. End-to-end
time was about the same on a task this short. It is one
small task, so take the numbers as a hint.

## Development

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
| `agent/skills` · `agent/lessons` | the bundled playbooks (with their licenses) · the bundled lessons |
| `ctf/` | evaluation scripts (the challenge sets aren't included) |
