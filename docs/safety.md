# Safety: what the agent can and can't touch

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
- **`/scope import`** also leaves from your machine: to GitHub only, for a list of all programs, so the name of yours isn't sent. Only you can run it.
- **HackerOne** ([its tools](tools.md#hackerone)) also works outside the sandbox: it only reads, from hackerone.com and api.hackerone.com, and follows no redirects.
- **Not sandboxed:** your own `!cmd` commands, and MCP servers you add. Those run as you, also in goals another agent gives (`osm -mcp`).
  osm checks what the agent sends them: addresses, and fields such as `host`, `target` or `domain`, must be in your scope, except for servers that only
  say what others saw (`"hearsay"`: Shodan, VirusTotal). A server you start by command gets
  your environment without the variables named like a key, token or password; what it needs goes into its `env` ([MCP servers](tools.md#mcp-servers)).

---

[← Reference](reference.md) · [All pages](README.md) · [Troubleshooting and questions →](troubleshooting.md)
