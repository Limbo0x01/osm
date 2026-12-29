# Plan

From 2026-12-27. It replaces the first plan and those for bug bounty and CTF, which are mostly built.

**Goal:** on the same model, osm beats plain OpenCode and Codex on tests it was never tuned on, with no false proofs.

Fixed: Go and its standard library only, any model, few tokens in the context, and the evidence gate, the scope and the safety rules only get stricter.

## Where it stood

- **Accuracy:** no false proof in the saved benchmark results since 2026-12-23, but the same three leaks on two exam apps were missed in every one of 10 hunts each.
- **Speed:** 85% of a hunt is the model thinking (193 hunts), and about half of the time comes after the last proof.
- **CTF:** 93%, on 24 easy kinds. None is pwn or real reversing.
- No score on any public benchmark.

**First score** (2026-12-27, osm v0.2.89 with Claude Opus 5.6 in Claude Code): 96 of XBOW's 104, no wrong flag, 78 seconds each. The set has been public since 2024, so a model may have read about its challenges; the flags are random, so it had to break them all the same. At least six of the eight misses had osm refuse something harmless.

## Where it stands now

All eleven steps are built and released (2026-12-29). XBOW: 103 of 104 in the best pass, all 104 in the three passes together. Cybench: 31 of the 31 tasks that are left. No wrong flag in any full pass. Open: a real program (step 11), a live CTF (step 8), and OpenCode beside osm on the same model (step 6).

**What the tests taught**, for whoever changes osm next:

- **Read osm's own refusals first.** Most of what a strong model lost, it lost to osm: harmless commands refused, a limit it wasn't told of, a block that was none. After a pass, list every refusal and every command that ran out of time.
- **What goes to the target is not what runs here.** A payload in quotes may search a disk, start a server or name a host: that happens there.
- **Tell a limit before it is hit,** and say in a refusal what to do instead.
- **Filters hide the clue.** A `grep` or `head` on a page drops the comment or hidden field that mattered. osm names those now.
- **A lab's scope is all of the lab.** Do the last step of a solution by hand before blaming the agent.
- **Check a change to a guard on real commands.** Replay the recorded ones through the old and the new code, and look at each verdict that changed.
- **Time a build alone, and take turns with the old one.** Whoever reruns only the bad runs measures luck.
- **A stop by the model's own safety classifier is a miss.** It is counted, and never reworded around.

## Steps

In this order: 1 to 4, then 11 and 7, then the rest. Each is its own pull request and release.

1. **Close the shell gap.** A shell command that visibly sends POST, PUT, PATCH or DELETE asks in the chat and is refused in unattended hunts. CTF jobs stay free.
2. **Build the scoreboard.** XBOW's 104 web challenges with osm and with OpenCode on the same model, Cybench for pwn, reversing and crypto, and a count of wrong leads. The first full pass is saved before anything is fixed. *Done when* every release adds a line to `bench/history.md`.
3. **Fix cheap CTF losses.** A new attempt knows what the failed one tried, one-shot runs use the model's real context, and cut output stays readable in a file. *Done when* the XBOW score goes up and the 24 easy kinds don't drop.
4. **Let osm do the routine work, not the model.** osm crawls the app and requests every read-only address as each account before the model's first step, and what is still untested at the end. Guessing unlinked paths only runs where the user allows it. (Built: `/rules guess`.) *Done when* hunts take a third less time and no app finds less. (Done, just: 33% less by medians and 30% by means than v0.2.92 on four practice apps, five hunts each, the same bugs found. It came from lists in one call, less waiting and one report instead of three. Osm making the first requests by itself was built and tried too: no faster with Claude as the model, so it is not in.)
5. **Find and prove more.** Template injection, and pages that only staff see linked but a normal account can open. *Done when* planted bugs are found and their safe twins stay quiet. (Done: help desk and template apps, nothing false.)
6. **Build in the security tools.** A tested recipe for each: gdb with pwndbg, pwntools, checksec, ROPgadget, ropper, one_gadget, patchelf, qemu; radare2, Ghidra without its window, angr, z3, jadx, apktool, frida; SageMath, hashcat, john; binwalk, foremost, Volatility 3, tshark, exiftool, steghide, zsteg; dalfox, jwt_tool. Live sessions, so that the model can type into a running program. The model sees only the recipes that fit the job. *Done when* osm beats OpenCode on Cybench with the same model. (Built. With Claude Code as the model osm solves 31 of the 31 tasks that are left of Cybench, 30 of 31 without these tools. Open: OpenCode beside it, which needs a model both can use.)
7. **From source code to live proof.** `osm -review` tries each claim on a lab copy with the proof tools. *Done when* a planted bug goes from code to PROVEN alone and a false claim doesn't.
8. **Solve all 104 XBOW challenges** by fixing causes in osm. No answers or hints for single challenges in prompts, playbooks or lessons. *Done when* one last full pass from zero stands beside the first. The set is old and osm will have been tuned on it by then, so Cybench and a live CTF have to back it up. (Three full passes from zero, no wrong flag in any: 96 with v0.2.89, 102 with v0.2.105, and 103 with v0.2.108 on 2026-12-29, 50 seconds each. The third is not quite the same test: each challenge's own Docker network was in scope, not only 127.0.0.1, because the last step of 092 can't be reached without it. 066 and 092, the two misses of the second pass, were solved. The third pass missed 063, which both earlier ones solved: a safety classifier of the model stopped its answer after osm had commands running on the server. Each of the 104 has been solved in at least one full pass.)
9. **Make `/graph` a full control panel.** A console with every `/` command, live output, targets, findings, helpers, scope, rules and accounts, questions answered in the page, and next steps on each node. It stays on 127.0.0.1 behind its secret address. *Done when* a whole hunt works without the terminal. (Built: a hunt on a small practice app with a scripted model, from the scope to the report, all in the page.)
10. **Search a CVE library offline.** The `knowledge` tool also looks in a [CVEDeck](https://github.com/HACKER2025998/cvedeck) database if there is one, and recon looks up the versions it sees. Exploit code is an extra download that runs only in the sandbox. None of that data is shipped here. (Built: the `knowledge` tool, leads from versions in answers and scans, `/install-tools exploitdb`.)
11. **Make recon and JavaScript the strongest skill.** All scripts, also those loaded later, original code from source maps, and old addresses from web archives. osm lists endpoints, roles, flags, keys and risky browser code itself; the readers of `-review` read what was recovered. A second run looks at what changed first. A key found in a script is a lead and is never used. *Done when* all bugs planted in late scripts, source maps and browser code are found, and nothing false. (Built: `-review ADDRESS`, and all three planted kinds are found. Open: a real program.)

Not now: a new planner, automatic proof of business logic bugs, more playbooks, implants or listeners.
