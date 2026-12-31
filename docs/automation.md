# Letting it work alone

## Goals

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

## Agents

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

## Let Claude Code guide osm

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

## Let Claude Code do the job itself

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

## One CTF challenge, no chat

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

---

[← Tools and playbooks](tools.md) · [All pages](README.md) · [Reference →](reference.md)
