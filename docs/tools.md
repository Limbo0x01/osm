# Tools and playbooks

## Scan with nuclei

If [nuclei](https://github.com/projectdiscovery/nuclei) is installed (its templates come with `nuclei -ut`), just ask:

- "scan http://shop.test with nuclei": exposed files, panels, misconfigurations and technologies.
- "use nuclei on http://shop.test/search?q=a": SQL injection, XSS, file reads and more in the address's parameters.
- "check http://shop.test for CVE-2021-41773 with nuclei", or name a product: "nuclei wordpress templates on …".

The scan stays in the scope, sends the program's headers, keeps its requests-a-second limit (50 if you set none), and can run
logged in as a test account. Templates that can harm a target never run; password guessing only if you ask for it by name.
Checks that need a public callback server are off. A match is a lead, not a proven bug: the agent has to confirm it.

## Work with Caido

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

## HackerOne

osm can read HackerOne: a program's policy and scope, and the bug reports that were made public. Nothing to set up. It needs Python 3.

- "I start on the HackerOne program gitlab: what are its rules?" The agent reads them. They never change osm's scope: you do, with `/scope`.
- "is this SSRF a duplicate on HackerOne?" It searches the program's public reports. No match doesn't mean the bug is new: most reports are never made public.
- "how did others find SSRF in import features?" It reads one or two public reports.

It only reads, and never sends a report. It starts when the agent needs it, runs outside the sandbox and talks to hackerone.com and
api.hackerone.com only. What the agent searches for goes to HackerOne; it is told to use the kind of bug and the program, nothing of your finding.

**Your own reports and private programs** need an API token (HackerOne → Settings → API Token). Set both before you start osm:

```
export HACKERONE_API_USERNAME=you HACKERONE_API_TOKEN=...
```

or put them into `~/.osm/config.json`, which the agent can't read: `"mcp": {"hackerone": {"env": {"HACKERONE_API_USERNAME": "you", "HACKERONE_API_TOKEN": "..."}}}`.
The model never sees the token. It does see what it reads with it (titles of your reports, private programs' rules), and a hosted model's provider then sees that too.

**Turn it off:** `"mcp": {"hackerone": {"off": true}}`; `"off"` works for every server there. A server of your own with the name `hackerone` takes its place.

## MCP servers

`/mcp add NAME` connects one of these, with the tools that send, attack or change something hidden from the model:

| Name | Gives the agent | Needs |
|---|---|---|
| `burp` | your running Burp's proxy history, scanner issues and Collaborator hits | PortSwigger's MCP extension in Burp |
| `rea` | reverse engineering of programs and apps | Node.js |
| `shodan` | open ports, services and DNS names, seen from outside | Node.js, `SHODAN_API_KEY` |
| `virustotal` | what is known of a file's hash, a domain or an address | Node.js, `VIRUSTOTAL_API_KEY` |
| `programs` | bug bounty programs and disclosure contacts | Node.js |

Another address for Burp: `/mcp add burp http://127.0.0.1:9999/mcp`. Any other server: `/mcp add NAME URL` or `/mcp add NAME COMMAND...`.

They run outside the sandbox, as you. `shodan`, `virustotal` and `programs` are other people's npm packages, held at one version. We read their source, and have not
tried them with a real key. In `~/.osm/config.json`, under `"mcp"`, each server can have:

- `"env": {"SOME_KEY": "{env:SOME_KEY}"}`: a server doesn't get the keys in your environment by itself, only what stands here. These are hidden from the model.
- `"hide": ["send_*"]`: tools the model doesn't see.
- `"hearsay": true`: it only says what others saw. That is never evidence, and it may be asked about hosts outside your scope, which it sends nothing.
- `"off": true`: kept, but not used.

## What osm knows

Besides the bugs [it can prove](../.github/README.md#what-it-can-prove), osm looks for others, with **181 playbooks** (JWT, OAuth, request smuggling, race conditions, pwn, crypto, …
see [`skills`](../skills)). Those it reports as leads for you to confirm.

**It picks the playbook itself.** Ask for "sqli in the search" and the steps come with your question. When an answer shows something
(a database error, a GraphQL endpoint, a parameter that names a file), osm tells the model which playbook that is.

**It works with 86 tools:** the 17 that `/tools` lists for recon and hunting, and 69 for CTFs, networks, logs and rules, wordlists and payload collections included.

**It knows your tools for CTFs.** With a CTF playbook, or when the files of a challenge call for it (a program, a capture, a picture, an `.apk`,
crypto code), the model gets commands for the programs you have, and only for those: gdb with pwndbg, pwntools, checksec, ROPgadget, ropper, one_gadget, patchelf,
seccomp-tools, Ghidra (C code, without its window), radare2, angr with z3, frida, qemu for other processors, jadx, apktool, ILSpy, SageMath, hashcat, john, binwalk, foremost, tshark, exiftool, zsteg, stegseek,
Volatility 3, jwt_tool, dalfox and more. A test runs every one of these commands on a sample inside the sandbox, as far as the program is installed. `/tools` shows which you have. The model can also type into a program while it runs: `gdb`, `nc HOST PORT`, a shell, a game.

#### Tools for CTFs

`/ctf-tools` (in a terminal: `osm -ctf-tools`) shows the programs by category, with a mark for each you have, and installs the others after a question.
`/ctf-tools pwn crypto` does only those. The categories: pwn, reverse, crypto, web, forensics, misc, malware, osint, ai-ml.
Three more are installed only by name: `network` (NetExec, Impacket, Certipy, SIPVicious), `blue` (Sigma, YARA) and `code` (gitleaks, Bandit). The CTF ones cover what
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

---

[← Proving bugs](proving-bugs.md) · [All pages](README.md) · [Letting it work alone →](automation.md)
