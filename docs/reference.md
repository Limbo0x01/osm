# Reference

## Commands

In what you type, a command osm knows turns cyan and an option it takes turns green: `/think high`. No color means a
typo.

| Command | |
|---|---|
| `/models`, `/connect [provider]` | pick the model, add a provider |
| `/fallback [provider/model ...]`, `/fallback off` | models that take over, in this order, when yours fails for good or its quota is used up: a long job goes on instead of stopping. The one that failed is asked again after 5 minutes; meanwhile the status line names the model that answers, marked `(fallback)`. Helpers get the same backups, also those with a model of their own. Pick ones with a context window as large as your model's: osm keeps the conversation within the smallest |
| `/workspace`, `/ws` | [one for each target](hunting.md#workspaces): pick, `new NAME`, `setup`, `show`, `delete NAME` |
| `/mission [NAME]`, `/mission NAME default` | [what the workspace is for](hunting.md#missions): `bounty`, `ctf`, `pentest`, `redteam`, `blueteam`, `dfir`, `malware`, `cloud`, `osint`, `ad`; start with it every time (`default off`: ask again) |
| `/new`, `/clear` | fresh conversation (`/clear` also empties the screen); `/resume` brings old ones back |
| `/resume`, `/retry` | continue an earlier conversation; send your last message again |
| `/scope [targets]`, `/scope file PATH`, [`/scope import PROGRAM`](hunting.md#from-a-bug-bounty-program), `/mode [mode]`, `/plan <task>` | what it may touch, what runs without asking, plan first |
| `/goal <text>`, `/goal max N`, `/goal resume` | [work in rounds until the goal is reached](automation.md#goals); the most rounds it may take; go on with one that stopped |
| `/think [level]`, `/steps [N]` | reasoning effort; tool steps per message |
| `/recon [target]` | map what belongs to a domain, AS number or "company" from public sources; bare: the map so far |
| `/fast-hunt DOMAIN [wishes]` | a quick hunt instead of an investigation: live hosts, old addresses with parameters from the web archives, then nuclei, dalfox (if installed) and the proofs |
| `/graph [target]` | [osm in your browser](recon-and-graph.md#osm-in-the-browser), with the map as a [live graph](recon-and-graph.md#the-graph); again: closes it |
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
| `/mcp`, `/hooks` | MCP servers ([HackerOne](tools.md#hackerone) comes with osm, [`/mcp add burp`, `rea`, `shodan` and others](tools.md#mcp-servers)), your own scripts that check or log tool calls |
| `/btw <question>` | a side question that doesn't touch the main conversation |
| `/ctf [URL] [description]` | solve the challenge in this folder, or at URL |
| `/help [command]`, `/exit` | |

Names from other agents work too: `/reset` `/model` `/config` `/usage` `/todos` `/permissions` `/rewind`
`/sessions` `/target` `/effort` `/version` `/flags` `/q`.

## Keys and mouse

| | |
|---|---|
| Enter · Alt+Enter | send · new line |
| Tab | complete a command; after it, what you used before: `/fast-hunt ` and `/recon ` list the domains of your scope and earlier targets, `/workspace ` your workspaces, others what you typed after them. ↑ ↓ choose. Commands that can hold keys (`/accounts`, `/rules`, `/connect`, `/mcp`) list nothing |
| Esc or Ctrl+C | stop the job; at the input line Ctrl+C copies highlighted text |
| Ctrl+V | paste into the input line |
| ↑ ↓ | your earlier messages |
| Ctrl+R | search your earlier inputs: type to filter, Enter puts one back on the line |
| Ctrl+← → · Alt+B / Alt+F | a word back or on |
| Ctrl+W · Ctrl+K · Ctrl+U | cut the word before, to the end of the line, everything; Ctrl+Y puts the last cut back |
| Ctrl+_ | undo the last change of the input |
| Ctrl+G | write the input in your editor (`$VISUAL`, `$EDITOR`, else `vi`): save and quit, and the text is on the input line |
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

The terminal's tab is named after the chat's first request, with a mark in front: `●` osm works, `◆` it asks you
before it goes on, `○` it waits for your next request. When it asks or is done while you are in another window, it
rings the terminal's bell and sends a desktop notification (`notify-send`, or the terminal's own over SSH).

## Where things live

| Path | |
|---|---|
| `~/.osm/config.json` | providers, keys (or `{env:NAME}` references), model, MCP servers, hooks (mode 0600) |
| `~/.osm/workspaces/<name>/` | `target.json`: scope, rules and test accounts (mode 0600); `notes.md`: its notes (`/memory`) |
| `~/.osm/runs/` | one folder per conversation: audit log, state, conversation (for `/resume`) |
| `~/.osm/exploitdb.zip` | Exploit-DB, from `/install-tools exploitdb`; a link if you picked another folder |
| `~/.osm/knowledge/` | your own references for the agent to search: notes, writeups, an exported index; nothing to build |
| `~/.osm/skills/<name>/SKILL.md` | playbooks: the bundled ones plus yours; the agent loads one when the bug fits (how to write one: `skills/README.md`) |
| `~/.osm/recon/` | one map per `/recon` target, as JSON and as markdown to read, and a folder with its tables, lists and reports |
| `~/.osm/lessons/` | lessons the agent wrote after proven wins; `/lessons` lists them, `/lessons forget <name>` deletes a wrong one |
| `~/.osm/clipboard.txt` | your last copy |

---

[← Letting it work alone](automation.md) · [All pages](README.md) · [Safety →](safety.md)
