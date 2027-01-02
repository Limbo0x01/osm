# Hunting

## Use it

Start osm in the folder you want the agent to work in. That folder is the only place it can write.

```sh
mkdir -p ~/hunts/acme && cd ~/hunts/acme
osm
```

osm first asks what you are working on: one of [ten missions](#missions). They are boxes that fill the terminal: arrows and Enter, a number (`0` is the tenth), or a click, and a second click to pick.
Then it asks where to work: here in the terminal, [in the browser](recon-and-graph.md#osm-in-the-browser), or here with the target's live graph in a window of its own.
Last, it asks for a [workspace](#workspaces) of that kind: pick one, or start a new one. For a new bug bounty workspace it asks who manages the program.

```
/scope app.acme.test,api.acme.test      what it may touch (default: this machine only)
/mode auto                              ask me before anything that changes something
find the login flow on https://app.acme.test and test it for auth bypasses
```

Type normally to give it a task, and follow up the same way. Press Esc to stop a job. Type `!cmd` to run a
command yourself; its output joins the conversation. (`!cmd` runs in your own shell, not in the sandbox.)

## A hunt, start to finish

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

## Workspaces

One for each target or program. It keeps the scope with what is out of it (`!host`), the `/rules`, the test accounts, the notes (`/memory`)
and the chats (`/resume`). Models, keys, playbooks, lessons, MCP servers and Caido are the same in all of them.

| | |
|---|---|
| `/workspace` or `/ws` | pick another one |
| `/ws setup`, `/mission dfir` | change what the open one is for (and who manages its program) |
| `/ws new shop` | make one and go there. It may touch only this machine until you set its `/scope` |
| `/ws show` | everything it holds |
| `/ws delete shop` | delete its scope, rules, accounts and notes, after asking. Chats and evidence stay in `~/.osm/runs` |
| `osm -w shop` | in a terminal: open it without asking. Goes with `-goal` and the other flags too; without it they use the one opened last |

- Switching starts a new conversation, so nothing of the last target reaches the model. Two terminals can work in two workspaces.
- osm enforces the scope, the header and the rate. A rule in words, such as "no testing of the checkout", goes in with
  `/rules note no testing of the checkout`: the agent is told it in every conversation, but nothing blocks it from breaking it.
- Already used osm before? The first workspace takes over your scope, rules, accounts, notes and chats.

### Missions

The mission of a workspace decides what the agent has ready:

| Mission | Tools from the first message | Playbooks named first | Programs | MCP servers offered | Not in osm |
|---|---|---|---|---|---|
| **Bug Bounty** `bounty` | proofs | hunt-plan, idor, sql-injection, xss, ssrf … | `/install-tools all` | burp, programs, shodan | – |
| **CTF** `ctf` | jobs | solve-challenge, ctf-web, ctf-pwn, ctf-reverse, ctf-crypto … | `/ctf-tools` | rea, burp, virustotal | – |
| **Penetration Testing** `pentest` | proofs | recon-network, network-services, cve-exploits, sql-injection, idor … | `/install-tools all`, `/ctf-tools network` | burp, shodan | An exploit framework such as Metasploit. Raw packets: scans are TCP connect scans. |
| **Red Team** `redteam` | recon | threat-model, initial-access, entra-id, active-directory, lateral-movement … | `/install-tools all`, `/ctf-tools network` | shodan | A command-and-control server, phishing infrastructure and BloodHound: osm plans and checks such steps, and doesn't run them. |
| **Blue Team** `blueteam` | files | alert-triage, log-hunting, windows-logs, cloud-logs, detection-rules … | `/ctf-tools blue` | virustotal | A connection to your SIEM or EDR, and live monitoring: osm reads logs that you export into its folder. |
| **Digital Forensics & Incident Response** `dfir` | files, jobs | incident-response, windows-artifacts, windows-logs, macos-incident, packet-capture … | `/ctf-tools forensics blue` | virustotal | Collecting evidence from a live or remote machine: you bring the image, memory dump, capture or logs. |
| **Malware Analysis & Reverse Engineering** `malware` | files, jobs | malware-triage, ctf-reverse, ctf-malware, patch-diff, firmware … | `/ctf-tools reverse malware blue` | rea, virustotal | A separate machine to run malware in. osm's sandbox shares your kernel and runs Linux programs only: use a virtual machine for behaviour. |
| **Cloud Security** `cloud` | files | cloud-misconfiguration, cloud-hardening, infrastructure-code, kubernetes, container-escape … | `/install-tools all`, `/ctf-tools code` | shodan | The cloud programs (aws, az, gcloud, kubectl) and scanners such as Prowler: osm uses the ones on your PATH and doesn't install them. It can't see your cloud logins. |
| **OSINT & Threat Intelligence** `osint` | recon | osint-methodology, osint-tools, recon-names, recon-ownership, recon-code … | `/install-tools all`, `/ctf-tools osint` | shodan, virustotal | A web search, social networks and dark web sources: osm asks its fixed list of public services (registries, certificates, DNS, archives, GitHub). |
| **Active Directory & Infrastructure Security** `ad` | files, jobs | active-directory, ad-certificates, windows-privesc, lateral-movement, network-services … | `/install-tools all`, `/ctf-tools network` | – | BloodHound, and poisoning or relaying on the local network: raw packets don't leave the sandbox. |

Each has a method of its own that the agent is told, with what osm lacks for it, so that it says so instead of pretending.

- **Change it** with `/mission` (or `/mission NAME`), or the **Mission** button of [osm in the browser](recon-and-graph.md#osm-in-the-browser). That starts a new conversation; `/resume` goes on
  with the last one, and the agent then hears of the new mission. Scope, rules, accounts and notes of the workspace stay.
- **The same one every time:** tick *Start with this mission every time* on the cards, or `/mission NAME default`. `/mission default off` has osm ask again.
- **Blue team, DFIR and malware** work on files: put the logs, image or sample into the folder that you start osm in. The commands for the files there come with your first message, as in a CTF.
- **No questions:** `osm -w NAME` opens that workspace at once. The browser opens only if you pick it.
- **Who manages the program** (bug bounty): self-managed, HackerOne, Bugcrowd, Intigriti, YesWeHack, Synack, Immunefi and 12 more, or any name you type. The agent is told.
  For HackerOne, Bugcrowd, Intigriti and YesWeHack, osm then offers to read a public program's scope. Elsewhere, set it with `/scope`.
- Nothing is locked away: a playbook or command of another mission still works by its name, and `/ctf` works as in a CTF anywhere.
- MCP servers run outside the sandbox, so osm adds them only after you type yes. Programs are never installed unasked.
- Workspaces made before osm asked are for bug bounty.

## Scope and network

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

### From a bug bounty program

`/scope import h1:acme` makes the scope from what a public program publishes. Also `bugcrowd:`, `intigriti:` and `yeswehack:`, or the program's address.
osm shows what it would allow, exclude and leave out, and why. Only when you type `yes` does it replace the scope.

- The data is the public copy at [bounty-targets-data](https://github.com/arkadiyt/bounty-targets-data), not the platform itself, so compare it with the
  program's page. Private programs aren't in it: set their scope by hand.
- **Left out:** whatever isn't clearly a host or a network, and whatever osm could only take wider than it is written: a path, a port other than
  80 and 443, `dev-*.acme.test`, apps and code, shared endings such as `*.co.uk`, private addresses, and entries whose note names exceptions.
- **Your own network stays out:** private addresses are excluded, also when a host of the program resolves to one.
- **Exclusions win.** An excluded host takes the names under it along, unless the program lists one of those. Is only a path or a port excluded,
  the whole host is. For a pattern such as `dev-*.acme.test`, or an entry blacked out in the data, every wildcard that could hold such a host is left out.
- **Exclusions in words** ("our partners' shops") are shown in yellow: osm can't enforce them, so keep to them yourself, or tell the agent with `/rules note`.
- An excluded name inside an allowed network can still be reached by its address. More than 1000 entries are refused: pick the part you want.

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

Tools that need the open internet can't work in there. For subdomains, DNS and the like use [`/recon`](recon-and-graph.md#recon), which asks public
services from outside the sandbox, or run a tool yourself with `!`. Then put the hosts you may test in the scope:

```
!subfinder -d acme.test -silent
/scope app.acme.test,api.acme.test,staging.acme.test
```

## Modes

| Mode | What runs without asking |
|---|---|
| `yolo` (default) | everything, except requests as a test account that may change something on the target |
| `auto` | reads; anything that may change something asks first |
| `ask` | nothing: every command asks |
| `plan` | nothing changes: the agent looks, then proposes a plan for you to approve |

When osm asks, click `[ run ]`, `[ skip ]` or `[ always ]`, or press y, n or a. Use `auto` or `ask` on live
targets.

## When osm stops by itself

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

---

[← Getting started](getting-started.md) · [All pages](README.md) · [Recon and the graph →](recon-and-graph.md)
