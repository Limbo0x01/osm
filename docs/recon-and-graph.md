# Recon and the graph

## Recon

```
/recon acme.test              # or "Acme Corp", or AS64500
/recon                        # the map so far
run                           # in a new conversation: puts /recon with the target of your scope on the input line
/fast-hunt acme.test          # no investigation: live hosts, old addresses with parameters, then a tool per kind of bug
```

osm investigates what belongs to a target: it looks something up, asks what the answer changes, and follows the lead that tells it most. A mail
server's network gives the company's registered name, that name gives its address space, a sister network a firm it once bought. It keeps a map of
domains, networks, hosts and how each was found, with the leads still open, in `~/.osm/recon/`. Run `/recon acme.test` again next month and it goes on.

- **The target sees nothing** of the lookups. They go to public services: crt.sh, Cert Spotter, CAIDA, RIPEstat, rdap.org and the registries behind it (who registered a name or address, and when), Cloudflare DNS, Shodan
  InternetDB, Microsoft and GitHub. Those services do see the names osm asks about, and your address. DNS questions go through public
  resolvers, which pass them on to the target's name servers.
  InternetDB is free for non-commercial use only: if you hunt for money, ask Shodan whether that covers you.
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

## osm in the browser

`/graph` prints an address. Open it, and you can do a whole hunt there, from the scope to the report, without going back to the terminal.

<p align="center">
  <img src="../agent/dashboard/docs/img/6-panel.png" alt="osm in the browser: the graph of a made-up target, osm's own console under it, a question about a request with Allow and Deny, and beside it the scope, next steps and findings with their evidence" width="100%">
</p>

- **The console is osm's own screen.** Every command, menu and question of the terminal is there, and Tab, the arrows and paste work as usual. A click on a
  `●` opens the whole output. Both stay in step, so you can type in either.
- **Mission** shows what the workspace is for. A click opens the [cards](hunting.md#missions) to change it. They also open by themselves when osm starts.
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

## The graph

`/graph acme.test` puts the recon map of a target in that page, as a picture that grows while the agent works. It opens during a job too, `/graph` alone with the target of that job. Before any work it shows what your [`/scope`](reference.md#commands) names; it follows when you change the scope or start a hunt on another target. You can start the agent's next job from it.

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
  <img src="../agent/dashboard/docs/img/5-hosts.png" alt="The graph of a made-up target: hosts that don't respond are dark with a light ring, orange words name Cloudflare, Akamai or nginx, blue words Windows or Linux, and the endpoints found in JavaScript hang on their host" width="85%">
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
  <img src="../agent/dashboard/docs/img/3-work.png" alt="The graph of a made-up target after W: untouched hosts are blue, looked at yellow, tested green, those with a finding red" width="85%">
  <br>
  <sub>After <code>W</code>: what is still blue, nobody has touched. A made-up target.</sub>
</p>

<p align="center">
  <img src="../agent/dashboard/docs/img/4-16bit.png" alt="The same kind of graph after G, as a 16-bit game: domains are castles, subdomains houses, findings red skulls, and a small wizard stands where the agent works" width="85%">
  <br>
  <sub>After <code>G</code>: castles are domains, houses subdomains, skulls findings, and the wizard is the agent.</sub>
</p>

"Tested" means at least 5 requests, or one and a conclusion of the agent; it doesn't mean safe. What came since you last had the graph open has a green ring; a
host that lost its address or stopped answering has an orange one. Delete takes a node off the graph for good; the agent's memory of it stays.

**5. Give the agent a job.** Right-click a node. That copies its name (right-click in osm pastes it) and opens a menu; the yellow lines are jobs.

<p align="center">
  <img src="../agent/dashboard/docs/img/2-menu.png" alt="The menu of a host: test this, curl it, find its pages, find JavaScript, scan with nuclei and more, each with its key" width="85%">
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
- **Start from a colleague's map:** in a new workspace (`/workspace new acme`) without a target, `/graph` opens an empty graph. Import the
  `.json` there and it becomes the map of the target it is about. The workspace remembers it, so the next `/graph` shows it again. Your scope
  stays as it is: name what the agent may touch with `/scope`. **A file of Burp** works there too: osm lists the domains in it and you tick
  the target's. Those come in with their pages, the rest by name only.
- **Import** takes in the `.json` that another osm exported, so two people can work on one target. New hosts, pages and notes
  appear in the graph at once. osm treats the file as somebody else's word: a note comes in as "imported from …" and never as
  proven, your own notes stay, and your [scope](hunting.md#scope-and-network) is not changed, so nothing new gets contacted because a file names it.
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

---

[← Hunting](hunting.md) · [All pages](README.md) · [Proving bugs →](proving-bugs.md)
