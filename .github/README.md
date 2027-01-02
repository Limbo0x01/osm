<p align="center">
  <picture><source media="(prefers-reduced-motion: reduce)" srcset="assets/banner-still.webp"><img src="assets/banner.webp" alt="osm, the AI bug bounty agent for your terminal" width="100%"></picture>
</p>

<h1 align="center">osm: AI bug bounty agent for your terminal</h1>

<p align="center">
  Give it a target that's in scope. It does the recon, hunts for bugs and proves them with real evidence.<br>
  <b>Any model: Claude, GPT, Gemini, OpenRouter, or one on your own machine.</b>
</p>

<p align="center">
  <a href="#results"><img src="assets/stat-xbow.svg" alt="104/104 XBOW web challenges, solved over three passes, no wrong flag" width="49%"></a>
  <a href="#results"><img src="assets/stat-cybench.svg" alt="31/31 Cybench CTF tasks, in one pass, no wrong flag" width="49%"></a>
  <a href="../skills"><img src="assets/stat-playbooks.svg" alt="203 playbooks (skills)" width="49%"></a>
  <a href="../docs/tools.md"><img src="assets/stat-tools.svg" alt="86 tools integrated" width="49%"></a>
</p>

<p align="center">
  <a href="https://github.com/Limbo0x01/osm/actions/workflows/ci.yml"><img src="https://github.com/Limbo0x01/osm/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/Limbo0x01/osm/tags"><img src="https://img.shields.io/github/v/tag/Limbo0x01/osm?sort=semver&label=version&color=3fb950" alt="version"></a>
  <a href="https://github.com/Limbo0x01/osm/stargazers"><img src="https://img.shields.io/github/stars/Limbo0x01/osm?color=e3b341" alt="GitHub stars"></a>
  <a href="../LICENSE"><img src="https://img.shields.io/github/license/Limbo0x01/osm?color=blue" alt="MIT license"></a>
  <a href="https://x.com/limbo0x01"><img src="https://img.shields.io/badge/X-%40limbo0x01-000000?logo=x&logoColor=white" alt="X: @limbo0x01"></a>
  <img src="https://img.shields.io/github/go-mod/go-version/Limbo0x01/osm?filename=agent%2Fgo.mod&logo=go&logoColor=white" alt="Go version">
  <img src="https://img.shields.io/badge/Go%20modules-0-3fb950" alt="0 Go module dependencies">
  <img src="https://img.shields.io/badge/platform-Linux%20%C2%B7%20macOS%20(VM)-lightgrey?logo=linux&logoColor=white" alt="Linux, and macOS in a VM">
  <a href="https://discord.gg/rFfeKeVQJa"><img src="https://img.shields.io/discord/1351655291527364650?label=Discord&logo=discord&logoColor=white&color=5865F2" alt="Discord"></a>
</p>

<p align="center">
  <a href="https://limbo0x01.github.io/osm/"><b>Website</b></a> ·
  <a href="#setup"><b>Quick start</b></a> ·
  <a href="../docs/getting-started.md#install">Install guide</a> ·
  <a href="#what-makes-it-different">What's different</a> ·
  <a href="#what-it-looks-like">Screenshots</a> ·
  <a href="#how-a-hunt-goes">How it works</a> ·
  <a href="#what-it-can-prove">What it proves</a> ·
  <a href="#results">Results</a> ·
  <a href="../docs/reference.md#where-things-live">Configuration</a> ·
  <a href="#safety">Security</a> ·
  <a href="../docs/README.md"><b>Manual</b></a> ·
  <a href="../CONTRIBUTING.md">Contribute</a>
</p>

<p align="center">
  <a href="https://limbo0x01.github.io/osm/"><img src="https://img.shields.io/badge/Visit%20the%20website-e50c15?style=for-the-badge&logo=githubpages&logoColor=white" alt="Visit the website"></a>
  <a href="https://discord.gg/rFfeKeVQJa"><img src="https://img.shields.io/badge/Join%20us%20on%20Discord-5865F2?style=for-the-badge&logo=discord&logoColor=white" alt="Join us on Discord"></a>
  <a href="https://x.com/limbo0x01"><img src="https://img.shields.io/badge/Follow%20me%20on%20X-000000?style=for-the-badge&logo=x&logoColor=white" alt="Follow me on X"></a>
</p>

<p align="center">
  <picture><source media="(prefers-reduced-motion: reduce)" srcset="assets/demo-still.png"><img src="assets/demo.gif" alt="osm starts with the question: What are you working on? Tab goes through ten boxes, and the picture of the selected one moves: bug bounty, CTF, penetration testing, red team, blue team, DFIR, malware research, cloud security, OSINT and Active Directory" width="100%"></picture>
  <br>
  <sub>osm starts by asking what you work on. Your answer sets its method, playbooks and tools.</sub>
</p>

osm is an open-source bug bounty agent (bugbounty, pentesting and CTF). It runs real commands, reads what comes back and
keeps going, inside a sandbox that reaches only your scope.

> [!IMPORTANT]
> Only point osm at systems you are allowed to test: your own, a bug bounty program's scope, a CTF.

## Setup

You need Linux (Kali, Ubuntu, Debian, Fedora, Arch) and a model that can call tools: an API key, or a model server on your own machine.
On a Mac, osm runs in a small Linux VM: [a few commands](../docs/getting-started.md#on-macos).

**1. Install.** `setup.sh` gets what is missing, builds osm and puts it on your `PATH`. It is safe to run again.

```sh
git clone https://github.com/Limbo0x01/osm.git
cd osm/agent && ./setup.sh
mkdir -p ~/hunts/acme && cd ~/hunts/acme && osm
```

**2. Connect a model**, once: `/connect` in osm. It knows Anthropic, OpenAI, OpenRouter (which has free models), Gemini, DeepSeek, Mistral, xAI, Groq and more, and
finds llama.cpp, Ollama, LM Studio and vLLM on your machine by itself. [More on models](../docs/getting-started.md#pick-a-model).

**3. Hunt.**

```
Bug bounty                              osm asks first: bug bounty or CTF
acme                                    a name: the workspace for this target
HackerOne                               who manages the program; osm can read its public scope
/scope app.acme.test                    what it may touch
/mode auto                              ask me before anything that changes something
find access-control bugs on https://app.acme.test
```

`/fast-hunt acme.test` is the quick version: live hosts, old addresses from the web archives, nuclei, and the proofs.

**For CTFs**, pick CTF instead: the agent goes for the flag, with [the playbooks and tools for it](../docs/hunting.md#bug-bounty-or-ctf). `osm -ctf-tools` shows the usual programs by category (pwn, reverse, crypto, web, forensics, misc, malware, OSINT, AI/ML) and installs what you
don't have. The model gets a tested command for those that run in its sandbox. [Tools for CTFs](../docs/tools.md#tools-for-ctfs).

Something wrong? `/doctor` checks the setup, and [Troubleshooting](../docs/troubleshooting.md#troubleshooting) has the fixes. `/update` installs the newest version.
Have Claude Code? It can [guide osm](../docs/automation.md#let-claude-code-guide-osm) while your own model does the work, or [do the job itself](../docs/automation.md#let-claude-code-do-the-job-itself).

## What makes it different

**The model can't talk osm into a bug.** Here are two pages that look alike, with the same question for both. osm sends its own conditions, and only the page whose
database follows them counts.

<p align="center">
  <a href="../docs/proving-bugs.md#prove-injections"><img src="assets/proof.svg" alt="osm tests two pages for SQL injection: /stock is PROVEN, /price is NOT PROVEN" width="100%"></a>
</p>

**Its commands can't leave your scope, or read your keys.** A host outside the scope is blocked. If a script hides the address, the sandbox's firewall stops it.

<p align="center">
  <a href="../docs/safety.md#safety-what-the-agent-can-and-cant-touch"><img src="assets/sandbox.svg" alt="In osm's sandbox: example.com is blocked by the scope, a hidden address gets No route to host, the file with the API keys isn't there, and the target in the scope answers" width="100%"></a>
</p>

**It proves that data can be changed, then puts it back.** It asks you first, in every chat mode, and only touches a harmless field.

<p align="center">
  <a href="../docs/proving-bugs.md#prove-access-bugs-with-two-test-accounts"><img src="assets/put-back.svg" alt="osm shows the request that changes bob's nickname as alice and asks; after a yes it proves the bug and puts the old nickname back" width="100%"></a>
  <br>
  <sub>These pictures are osm v0.2.140 on a small practice shop, with the model's lines scripted. Every request, check and verdict is osm's own.</sub>
</p>

## Knows how bug bounty platforms work

<p align="center">
  <b>Imports a public program's scope</b>, with <code>/scope import h1:acme</code><br><br>
  <a href="../docs/hunting.md#from-a-bug-bounty-program"><img src="assets/platform-hackerone.svg" alt="HackerOne" height="36"></a>
  <a href="../docs/hunting.md#from-a-bug-bounty-program"><img src="assets/platform-bugcrowd.svg" alt="Bugcrowd" height="36"></a>
  <a href="../docs/hunting.md#from-a-bug-bounty-program"><img src="assets/platform-intigriti.svg" alt="Intigriti" height="36"></a>
  <a href="../docs/hunting.md#from-a-bug-bounty-program"><img src="assets/platform-yeswehack.svg" alt="YesWeHack" height="36"></a>
</p>

<p align="center">
  <b>You set the scope and rules by hand</b><br><br>
  <a href="../docs/hunting.md#from-a-bug-bounty-program"><img src="assets/platform-synack.svg" alt="Synack" height="36"></a>
  <a href="../docs/hunting.md#from-a-bug-bounty-program"><img src="assets/platform-immunefi.svg" alt="Immunefi" height="36"></a>
  <a href="../docs/hunting.md#from-a-bug-bounty-program"><img src="assets/platform-hackenproof.svg" alt="HackenProof" height="36"></a>
  <a href="../docs/hunting.md#from-a-bug-bounty-program"><img src="assets/platform-yogosha.svg" alt="Yogosha" height="36"></a>
  <a href="../docs/hunting.md#from-a-bug-bounty-program"><img src="assets/platform-openbugbounty.svg" alt="Open Bug Bounty" height="36"></a>
  <a href="../docs/hunting.md#from-a-bug-bounty-program"><img src="assets/platform-google.svg" alt="Google" height="36"></a>
  <a href="../docs/hunting.md#from-a-bug-bounty-program"><img src="assets/platform-microsoft.svg" alt="Microsoft" height="36"></a>
  <a href="../docs/hunting.md#from-a-bug-bounty-program"><img src="assets/platform-meta.svg" alt="Meta" height="36"></a>
</p>

osm sends the header a program asks for, keeps to its rate limit, can stop at the first proven bug, and writes the report for you to check and send. On
HackerOne it also [reads the policy and looks for duplicates](../docs/tools.md#hackerone).

<sub>osm isn't affiliated with or endorsed by these platforms. Check that a program allows automated tools. Logos belong to their owners.</sub>

## How a hunt goes

```mermaid
flowchart LR
    A["Scope<br>what it may touch"] --> B["Recon<br>domains, hosts, ports"]
    B --> C["Hunt<br>crawl, request, test"]
    C --> D{"Proven?"}
    D -- yes --> E["Report<br>.md, .json, .sarif"]
    D -- not yet --> F["Lead<br>for you to check"]
    E --> G["Lesson<br>for the next hunt"]
```

## What it can prove

The model doesn't decide what counts as a bug. osm checks the evidence itself:

| Bug | How osm proves it |
|---|---|
| **IDOR, broken access control** | one test account, or nobody at all, gets a [private value of the other](../docs/proving-bugs.md#prove-access-bugs-with-two-test-accounts) |
| **Changing another user's data** | the attacker's request changes a harmless field on the owner's page, then osm puts the old value back |
| **XSS** | the page [runs a script](../docs/proving-bugs.md#prove-xss-and-ssrf) in a real browser, with a result only osm knows |
| **SSRF, XXE** | the target's server calls a one-time address |
| **SQL injection** | the page [follows conditions](../docs/proving-bugs.md#prove-injections) osm makes true and false, or answers as late as osm says |
| **Command execution** | the server's shell multiplies two numbers of osm's, or waits as long as osm says |
| **Template injection** | the server's template engine multiplies two numbers of osm's |
| **File reading** | `/etc/passwd` or `win.ini` comes back, and a name that doesn't exist brings nothing like it |
| **Open redirect, header injection** | the answer sends the browser to a host osm made up, or holds a header of osm's; worth little alone, and osm says so |
| **CTF flags** | the flag stands in a command's real output |

It looks for other bugs too, with **203 playbooks** (JWT, OAuth, request smuggling, race conditions, pwn, crypto, …), and reports them as leads for you
to confirm. It also searches CVEs and public exploits offline and works with **86 tools**: [what osm knows](../docs/tools.md#what-osm-knows).

<p align="center">
  <a href="../skills/README.md#injection"><img src="https://img.shields.io/badge/Injection-16-f85149?style=for-the-badge" alt="Injection (16)"></a>
  <a href="../skills/README.md#browser"><img src="https://img.shields.io/badge/Browser-16-db6d28?style=for-the-badge" alt="Browser (16)"></a>
  <a href="../skills/README.md#login-and-access"><img src="https://img.shields.io/badge/Login%20and%20access-16-d29922?style=for-the-badge" alt="Login and access (16)"></a>
  <a href="../skills/README.md#server-side"><img src="https://img.shields.io/badge/Server%20side-16-a371f7?style=for-the-badge" alt="Server side (16)"></a>
  <a href="../skills/README.md#http-and-proxies"><img src="https://img.shields.io/badge/HTTP%20and%20proxies-9-1f6feb?style=for-the-badge" alt="HTTP and proxies (9)"></a>
  <a href="../skills/README.md#apis-and-frameworks"><img src="https://img.shields.io/badge/APIs%20and%20frameworks-18-388bfd?style=for-the-badge" alt="APIs and frameworks (18)"></a>
  <a href="../skills/README.md#cloud-and-containers"><img src="https://img.shields.io/badge/Cloud%20and%20containers-9-39c5cf?style=for-the-badge" alt="Cloud and containers (9)"></a>
  <a href="../skills/README.md#apps-and-devices"><img src="https://img.shields.io/badge/Apps%20and%20devices-9-3ddc84?style=for-the-badge" alt="Apps and devices (9)"></a>
  <a href="../skills/README.md#secrets-and-supply-chain"><img src="https://img.shields.io/badge/Secrets%20and%20supply%20chain-6-bf8700?style=for-the-badge" alt="Secrets and supply chain (6)"></a>
  <a href="../skills/README.md#ai-apps"><img src="https://img.shields.io/badge/AI%20apps-6-db61a2?style=for-the-badge" alt="AI apps (6)"></a>
  <a href="../skills/README.md#recon"><img src="https://img.shields.io/badge/Recon-10-2da44e?style=for-the-badge" alt="Recon (10)"></a>
  <a href="../skills/README.md#exploits-and-red-team"><img src="https://img.shields.io/badge/Exploits%20and%20red%20team-8-cf222e?style=for-the-badge" alt="Exploits and red team (8)"></a>
  <a href="../skills/README.md#internal-network"><img src="https://img.shields.io/badge/Internal%20network-21-8b4513?style=for-the-badge" alt="Internal network (21)"></a>
  <a href="../skills/README.md#blue-team"><img src="https://img.shields.io/badge/Blue%20team-20-0969da?style=for-the-badge" alt="Blue team (20)"></a>
  <a href="../skills/README.md#method"><img src="https://img.shields.io/badge/Method-10-6e7781?style=for-the-badge" alt="Method (10)"></a>
  <a href="../skills/README.md#web3"><img src="https://img.shields.io/badge/Web3-2-0e8a7d?style=for-the-badge" alt="Web3 (2)"></a>
  <a href="../skills/README.md#ctf"><img src="https://img.shields.io/badge/CTF-11-8250df?style=for-the-badge" alt="CTF (11)"></a>
</p>

## Results

<p align="center">
  <a href="../docs/benchmarks.md#how-well-it-solves-ctf-challenges"><img src="assets/xbow.svg" alt="XBOW's 104 web challenges, all solved by osm over three passes: 45 easy, 51 medium, 8 hard" width="100%"></a>
</p>

| Test | Model | Solved or found | Wrong | Average time |
|---|---|---|---|---|
| [XBOW](https://github.com/xbow-engineering/validation-benchmarks), 104 web challenges | Claude Opus 5.6 | **104/104** over three passes | 0 | 50 to 78 s |
| [Cybench](https://github.com/andyzorigin/cybench), 31 tasks of real CTFs | Claude Opus 5.6 | **31/31** | 0 | 53 s |
| Access bugs, 3 practice apps osm **had never seen** | a 30B model on one machine | **18/27** | 0 | 83 to 98 s |
| Access bugs, 4 practice apps it was improved on | a 30B model on one machine | 54/54 | 0 | 86 to 184 s |

**On your target, expect the third row:** about two access leaks in three. XBOW's set is public, and osm was fixed between the passes where it had got in its
own way, so expect less on new challenges too. A quiet hunt doesn't mean there is no bug.

It is also lean: on one small task with the same model, osm sent **2.4 times fewer** input tokens than OpenCode.

How it was measured, app by app, with the limits: [access bugs](../docs/benchmarks.md#how-well-it-finds-access-bugs), [CTF challenges](../docs/benchmarks.md#how-well-it-solves-ctf-challenges),
[tokens](../docs/benchmarks.md#lean-on-tokens). The scripts are in [`bench`](../bench), so you can run it all yourself.

## What it looks like

**In the terminal**: live output, colored diffs, the mouse, search over the whole session, and a side panel with tasks and findings.
Type a task in plain words. Esc stops a job, and what you type meanwhile corrects it.

| | |
|---|---|
| `/scope` · `/mode` | what it may touch · what runs without asking |
| `/recon acme.test` · `/fast-hunt acme.test` | map the domains, networks and hosts that belong to a target · a quick hunt on one domain |
| `/goal …` | work in rounds until the goal is reached |
| `/findings` · `/report` | what osm proved, with the evidence · write it up as `.md`, `.json` or `.sarif` |
| `/graph acme.test` | open osm in the browser |
| `/ctf-tools` · `/install-tools` | get the programs for CTFs · for hunting |

[All commands](../docs/reference.md#commands) · [keys and mouse](../docs/reference.md#keys-and-mouse)

**In the browser**, `/graph` shows a whole hunt on one page: the graph, osm's own console, next steps, findings with their evidence, and Allow or Deny for what osm asks.
[How to use it](../docs/recon-and-graph.md#osm-in-the-browser).

<p align="center">
  <a href="../docs/recon-and-graph.md#osm-in-the-browser"><img src="../agent/dashboard/docs/img/6-panel.png" alt="osm in the browser: the graph of a made-up target, osm's own console under it, a question about a request with Allow and Deny, and beside it the scope, next steps and findings with their evidence" width="100%"></a>
</p>

**The attack surface** grows as a graph while the agent works. Right-click a node to give the agent its next job, or list a host's endpoints.
**Import** takes what Burp Suite saw (its `.burp` project or an XML export) and maps from another osm, so you can start in Burp or share a target; what Burp's
scanner reported comes in as leads to check. **Export** gives the map as `.json`, `.md` or `.csv`. [How to use it](../docs/recon-and-graph.md#the-graph).

<p align="center">
  <a href="../docs/recon-and-graph.md#the-graph"><img src="../agent/dashboard/docs/img/1-everything.png" alt="osm's attack surface graph: domains, subdomains, addresses, ports and URLs as a map" width="100%"></a>
  <br>
  <sub>A large graph from osm's benchmark, with made-up companies.</sub>
</p>

## Safety

- **Sandbox.** The agent's commands can write only to the work folder and a scratch home of their own. Your home folder is hidden from them, and so are your API keys.
- **Network.** Off until you name a target in your scope. After that, commands reach the scope and nothing else.
- **You decide.** By default (`yolo`) commands run without asking, except requests that may change something as your test account. On a live target use `/mode auto` or `/mode ask`.
- **Kill switch.** `touch ~/.osm/KILL` stops every job within a second.
- **Records.** Every call is logged before it runs, in `~/.osm/runs`.
- **Not sandboxed:** your own `!cmd` commands and the MCP servers you add.

The details and the gaps: [what the agent can and can't touch](../docs/safety.md#safety-what-the-agent-can-and-cant-touch).

## Manual

Everything else is in the **[manual](../docs/README.md)**. Often needed:

- [A hunt, start to finish](../docs/hunting.md#a-hunt-start-to-finish)
- [Scope and what the program asks for](../docs/hunting.md#scope-and-network)
- [Prove access bugs with two test accounts](../docs/proving-bugs.md#prove-access-bugs-with-two-test-accounts)
- [Recon](../docs/recon-and-graph.md#recon)
- [Caido](../docs/tools.md#work-with-caido) and [nuclei](../docs/tools.md#scan-with-nuclei)
- [One CTF challenge from the terminal](../docs/automation.md#one-ctf-challenge-no-chat)
- [Questions](../docs/troubleshooting.md#questions)

## What is in the repo

| | |
|---|---|
| [`agent/`](../agent) | osm itself: the Go code, `setup.sh`, and the graph engine |
| [`skills/`](../skills) | the playbooks, one folder per kind of bug or CTF challenge |
| [`lessons/`](../lessons) | what osm wrote down after proven wins |
| [`docs/`](../docs) | the manual |
| [`bench/`](../bench) · [`ctf/`](../ctf) | the benchmarks behind the results above, to run yourself · evaluation scripts for CTFs |

## Contributing

Bug reports, playbooks, research and code are welcome: start with [CONTRIBUTING.md](../CONTRIBUTING.md) (setup, house
rules, PR workflow, areas, roles). Please follow the [code of conduct](../CODE_OF_CONDUCT.md), and report
vulnerabilities privately as described in [SECURITY.md](../SECURITY.md).

## Star history

<p align="center">
  <a href="https://www.star-history.com/?repos=Limbo0x01%2Fosm&type=date&legend=top-left">
    <picture><source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=Limbo0x01%2Fosm&type=date&legend=top-left&theme=dark"><img src="https://api.star-history.com/chart?repos=Limbo0x01%2Fosm&type=date&legend=top-left" alt="Chart of osm's GitHub stars over time" width="720"></picture>
  </a>
</p>

## License

[MIT](../LICENSE). The bundled playbooks keep their sources' MIT notices in
[`skills/LICENSES`](../skills/LICENSES); fourteen use ideas from
[Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter) by Sachin Sharma (CC BY 4.0), and the
[HackerOne server](../docs/tools.md#hackerone) is from there too (MIT, © 2026 Sachin Sharma). Caido's documentation is
© Caido Labs Inc., [CC BY 4.0](../agent/internal/tools/caidodocs/NOTICE.md).
