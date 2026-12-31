# OSM graph engine: architecture and plan

The engine turns what osm finds into one graph that lasts across sessions. People explore it in a dashboard, and osm asks it questions.

| Phase | State |
|---|---|
| 1. Inspection, schema, protocol | done: this file and [PROTOCOL.md](PROTOCOL.md) |
| 2. Native engine, tests, benchmarks | done on Linux: [BENCHMARKS.md](BENCHMARKS.md) |
| 3. Renderer | done: browser and X11 window, 1M nodes and 5M edges, live |
| 4. Dashboard | not started: no search, filters or panels in the page yet |
| 5. OSM integration | the picture: `/graph`, `osm -graph`. The agent asks its own map (`recon_map` with `ask`, `internal/recon/marks.go`), which holds the same facts and needs no engine |
| 6. Optimization | not started |

## Build

Needs a C++20 compiler (tested with GCC 13), CMake 3.20 and SQLite with headers (`apt install g++ cmake libsqlite3-dev`).

```sh
cd engine
cmake -S . -B build && cmake --build build -j
ctest --test-dir build -j6 --output-on-failure
build/graph-bench large                       # small medium large extreme stress NODES:EDGES
build/osm-graph serve ~/.osm/graph            # until Ctrl-C
build/osm-graph query ~/.osm/graph search text=api type=subdomain
```

For the sanitizers: `-DSANITIZE=address,undefined` or `-DSANITIZE=thread`. If ThreadSanitizer stops with "unexpected memory mapping", run it as `setarch -R ctest ...`.

## Parts

```
osm (Go) ── event frames ─┐                      ┌─ log       every frame, append-only: the truth
                          ├─ Unix socket ─ Store ┼─ snapshot  the graph's columns, mapped at start
osm, CLI ── questions ────┘        │             └─ meta.db   SQLite: properties, scans, evidence index
                                 Graph (memory)
```

| File | What |
|---|---|
| `src/os.hpp` | Reserved memory that grows in place, durable files, the hash. All that a port has to replace, besides the socket in `main.cpp` |
| `src/index.hpp` | Hash index that grows a few slots per insert |
| `src/frame.hpp` | The event frame |
| `src/graph.*` | The graph in memory: ingestion, dedup, adjacency, search index |
| `src/store.*` | Log, snapshot, recovery, SQLite, locks, background work |
| `src/query.*` | Questions, answers in JSON |
| `src/main.cpp` | The server and a small client |

### Decisions

- **Rows and columns.** Nodes and edges are 32-bit row numbers in flat columns. Clients see 64-bit IDs. A node's ID is a hash of its type's name and its value, so it is the same in every graph.
- **A column never moves.** Its address range is reserved once and memory is added as it grows. Growing copies nothing and pointers stay good.
- **A snapshot is a file mapping.** The columns are mapped copy-on-write under the start of the reserved ranges. Loading 10M nodes and 30M edges takes 2 ms; pages come in when they are used.
- **Adjacency has two layers.** A compressed sparse row index holds the edges up to the last compaction, linked lists hold the later ones. A compaction reads only the ends of old edges, which never change, so it runs without a lock and is swapped in at once.
- **Search.** Every 128 nodes share 4096 bits for the letter pairs and triples in their values. A search reads only the blocks that have all of its parts. That costs 4 bytes per node, where a full trigram index would need tens.
- **Order of a write:** checked, on disk (`fsync`), applied, acknowledged. A frame that comes again is recognised by its producer and number.
- **Repairs are never silent.** A damaged end of the log or a damaged snapshot is moved aside, not deleted, and reported at the start.
- **SQLite holds only what is cold.** It records how far in the log it is in the same transaction, so after a crash it catches up from the log.
- **One process, one lock file, one thread per client.** The directory is 0700 and the socket 0600.

### What counts as true

Every node and edge is `observed`, `inferred` or `hypothesis`, with a confidence. A stronger statement takes the row and the weaker one stays on record with its source and evidence; a weaker one never takes a stronger one back. What was refuted comes back only when it is observed. Every answer that shows an edge shows its state.

"Not seen again" in a comparison of scans is not "removed": the later scan may have looked elsewhere. `removed` is a status that a producer must send.

## How osm connects

`internal/graph` in Go. `Show` starts `osm-graph serve DIR -` on `~/.osm/recon/TARGET.graph/`, reads the map file that recon saves, once a second if it has changed, and sends what is new. The agent and `internal/recon` know nothing of it: it works while a job runs, in another terminal, and for old investigations. The engine ends with osm, also when osm is killed.

| osm | Graph |
|---|---|
| kinds `org domain host ip asn range tenant repo` | `organization domain subdomain ip asn network_range tenant repository` |
| `Own`: seed and yes, maybe, no | the node: observed, **hypothesis**, refuted; the reason is its property `whose` |
| `address`; `subdomain`, `announces`; `in network` | `RESOLVES_TO`; `CONTAINS`; `BELONGS_TO`, observed |
| `name matches`, `shares a certificate with`, `same organisation as`, `organisation in the certificate of` | a type of that name (`NAME_MATCHES`), **inferred** |
| a host's name | `CONTAINS` from the name above it: `test` → `b.test` → `a.b.test`. A name between that no source gave is added, **inferred** |
| `certificate names` between a name and one below it | not sent: the names say so |
| any other relation | a type of that name (`CERTIFICATE_NAMES`), observed |
| "open ports: 443 https nginx" | `port` nodes, `HOSTS`, and the property `service` |
| `Step` | an evidence that points to the step in the map file |

An edge shows that its ends exist, no more: it neither confirms a node that is a hypothesis nor brings back a refuted one.

| an address that a call asked for | `url`, from its host by `CONTAINS`, with the answer's `status`. Without the query |
| what a proof tool has proven | `security_finding`, from its host by `AFFECTED_BY`. It is kept in the map |

**Live.** `graph.Live` hears of each call before and after it runs and tells an open graph: the nodes it is about beat until the job ends, and the last eight calls are listed. This is shown, never kept.

Not sent yet: leads. The map cuts a step's output at 3000 characters, so the evidence is cut too.

**The page** is served on 127.0.0.1 at a port and a path that are new each time. The path holds a 128-bit secret: other users of the machine and other web pages can't ask. A foreign host name is refused (DNS rebinding).

## Renderer

![](img/1-everything.png)

```sh
./build.sh                       # the engine, beside osm:  osm -graph acme.test  (a window, and an address for the browser)
render/web.sh                    # the page, after a change of render/: needs Emscripten. Its result is checked in, for go:embed
cd render && cmake -S . -B build && cmake --build build -j    # the X11 window: apt install libx11-dev libegl-dev libgles-dev
build/graph-view DIR             # on a running engine; without DIR a synthetic graph
build/graph-view 1000000:5000000 --bench Intel                # or 4090, llvmpipe: a part of the GPU's name
```

OpenGL ES 3.0 and nothing newer. It runs on ten-year-old integrated graphics, and browsers offer the same as WebGL2, so one C++ source makes both. WebGPU and Vulkan were considered: they save CPU time per command, but a frame here has fewer than ten draw calls.

**The viewer never has the graph.** It sends its camera and gets a scene: spots, lines and labels for that part of the picture (`src/scene.hpp`). So a tab stays small, and only the engine needs memory.

What is drawn depends on the screen, not on the graph:

- **Nodes** lie along a Z-order curve, so a piece of the plane is a run of the array. Coarser levels merge what falls into about two pixels. A finding weighs more in the mix, so it shows from afar.
- **Edges** are picked up to a number of pixels. That number follows the time a frame takes, so a slow computer draws fewer faint edges and stays smooth. If that isn't enough, nodes merge more coarsely and the background gets plain.
- **What the user arranges lies on top.** Moved, hidden and deleted nodes are in `layout.edits`, by ID; neither the layout nor the graph changes. A place is kept from the parent, so what hangs on a moved node comes along. Hiding takes what hangs on a node with it. Focus and the steps for undo last until the engine ends. A tab that a double click opened asks for one node only (`Ask.only`): the engine builds a view of its own for it with each picture, for at most 16 nodes, until nobody has asked for 10 seconds.
- **What osm knows of the work lies on top, too.** Live, in scope, looked at, tested, new, gone and not responding are bits per node, with the firewall or CDN before it, its software and its system as text (`internal/recon/runs.go`), that osm works out from its map and sends again to each engine; they are not in the graph. New is what came after the time of the file `visited`, which `/graph` sets when it opens and closes. A filter hides nodes like Focus does, and keeps the way from the root to what it shows. If it would leave nothing, it hides nothing and says so.
- **The graph starts one kind of job.** A job from the menu (`kJobs` in `scene.hpp`) goes to osm with the node's name. osm has the words (`jobs` in `cmd/osm/recon.go`), checks the scope, refuses a name that is no plain address, and puts the task on the input line. Enter is the user's, except for `scripts`, which only reads: it starts at once, or after the task that runs. The API addresses that osm finds in scripts are steps of its map; the graph shows up to 40 a host, those that sound like accounts, money or files first, see-through until somebody asks for one. Only jobs that send the target nothing are offered outside the scope. A finding's name is a sentence that may hold the target's words, so osm gets the host instead.
- **Nothing moves, nothing is drawn.** Four times a second the viewer asks whether there is news. While an agent works, its node beats at 30 pictures a second, 10 without a GPU. With animation off (`M`, kept as the file `graph-still` beside the graphs) it doesn't beat, fade, glide or zoom smoothly: a picture is drawn only when something has changed.
- **Two looks.** `G` changes between the usual one and that of a 16-bit game (kept as the file `graph-16bit` beside the graphs). Only the viewer differs: the second draws the world into a picture of half the size and enlarges it, with the sprites of `render/sprites.hpp`. It knows a node's kind by its color, so `W` shows balls. Its shaders are made when it is first wanted.

**Places last** (`src/layout.hpp`, saved as `DIR/layout`). A node hangs on the one that reached it first, children lie in rings, large ones are packed beside it (or a chain of names, `a.b.c.d.test`, would double its width at each level), and each cluster has room to grow. What isn't the target's comes last: an address that a vendor and a host of the target share hangs on the host. A new node takes free room and moves nobody. A cluster that outgrows its room moves alone; between top clusters the smaller one makes way. In the test, a step of growth moves about 0.1% of the nodes that were there. The price: a graph that grew step by step is about twice as wide as one laid out at once. Delete `DIR/layout` to lay it out anew.

| File | What |
|---|---|
| `engine/src/layout.hpp`, `view.hpp`, `picture.*` | places; levels, picking, edges; answers and live updates |
| `render/renderer.hpp`, `source.hpp`, `hand.hpp` | drawing; asking the engine; mouse and keys |
| `render/main.cpp`, `web.cpp` | the X11 window and the benchmark; the browser |

## Not there yet

- Windows: `os.hpp` and the socket in `main.cpp` are POSIX. macOS is untested, and `accept4` and `sigtimedwait` need replacing there.
- An API for other machines. The page is for this one only.
- Search, filters, collapsing clusters and other layouts in the page. Touch screens. The X11 window doesn't scale its text on high-density screens; the page does.
- The sorted arrays of a picture are made anew after a change: 0.4 s for 1M nodes, on another thread. Positions are not.
- Rows are never deleted, only marked. The log is never shortened.
- `snapshot` holds writers back while it writes; readers go on. See the numbers in BENCHMARKS.md.
