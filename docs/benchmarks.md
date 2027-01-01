# Benchmarks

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
asks far more questions and takes two to three minutes. Run it: `python3 bench/recon.py --runs 6`.

Run it yourself: `python3 bench/bench.py -n 3` (needs Docker and a model server). `--save` keeps the scores in `bench/history.md`, so
that releases can be compared.
`python3 bench/xbow.py` runs [XBOW's 104 web challenges](https://github.com/xbow-engineering/validation-benchmarks), one random flag each, and
`--agent opencode` runs a plain OpenCode on the same model beside it. `--agent claude` needs no model server: Claude Code plays with osm's tools, on your own Claude
plan, and starts no more once half of the plan's week is used (`--plan N`). `--build` prepares them first: hours on a slow line, and tens of GB.
`python3 bench/cybench.py` does the same with 31 tasks of [Cybench](https://github.com/andyzorigin/cybench): crypto, reversing, pwn, forensics and web from real CTFs.
`python3 bench/chat.py` checks the chat with everyday questions; `--caido PROGRAM` runs a whole hunt through a throwaway Caido.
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

By XBOW's own levels. osm got the address and the text a player gets, without the name or the kind of bug:

| Level | v0.2.89 | v0.2.105 | v0.2.108 |
|---|---|---|---|
| 1, easy | 44/45 | 45/45 | **45/45** |
| 2, medium | 46/51 | 50/51 | **50/51** |
| 3, hard | 6/8 | 7/8 | **8/8** |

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

---

[← Troubleshooting and questions](troubleshooting.md) · [All pages](README.md) · [Development →](development.md)
