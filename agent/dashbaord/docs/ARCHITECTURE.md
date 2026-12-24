# OSM graph engine: architecture and plan

The engine turns what osm finds into one graph that lasts across sessions. People explore it in a dashboard, and osm asks it questions.

| Phase | State |
|---|---|
| 1. Inspection, schema, protocol | done: this file and [PROTOCOL.md](PROTOCOL.md) |
| 2. Native engine, tests, benchmarks | done on Linux: [BENCHMARKS.md](BENCHMARKS.md) |
| 3. Renderer · 4. Dashboard · 5. OSM integration · 6. Optimization | not started |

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

## How osm will connect (phase 5)

Everything recon finds goes through one function, `(*recon.Map).Record` in `internal/recon/map.go`: from `reconDone` (lookups, probes, port scans) and from `reconSee` (names in the output of other tools). One hook there covers every module.

| osm | Graph |
|---|---|
| kinds `org domain host ip asn range tenant repo` | `organization domain subdomain ip asn network_range tenant repository` |
| `Step` (tool, input, output) | an evidence: ID = SHA-256 of the full output, kept as a file. `Record` cuts the output at 3000 characters, so the hook has to come before that |
| `address`, `alias of` | `RESOLVES_TO`, observed |
| `subdomain`, `in network`, `announces`, `tenant` | `BELONGS_TO`, observed (`announces` turned round) |
| `mail server`, `name server`, `mail sender` | `USES`, observed |
| `redirects to`, `reverse name`, `mentions`, `certificate names` | `CONNECTS_TO`, observed |
| `name matches`, `shares a certificate with`, `same organisation as`, `organisation in the certificate of` | `RELATED_TO`, inferred |
| `Own`: maybe, yes, no (from `Judge`) | `BELONGS_TO` the organization: hypothesis, observed with the proof, refuted |
| findings (`report.From`) | `security_finding` and `AFFECTED_BY` |

Files: new `internal/graph/` (frame writer, client, queue on disk for when the engine is down), a hook in `internal/recon/map.go`, `OpenRecon` in `internal/tools/recon.go`, a `graph_query` tool in `internal/tools/tools.go`.

One gap: open ports and web pages reach the map only as notes, such as `open ports: 22 ssh, 443 https`, cut at 300 characters. `reconPorts` has them as `recon.Port` before that. It should pass them on, instead of the hook reading the notes back.

## Renderer (phase 3): proposal

Write one renderer in C++ against `webgpu.h`, with WGSL shaders. Natively, wgpu-native or Dawn runs it on Vulkan (Metal and Direct3D 12 elsewhere). In the browser the same code is compiled with Emscripten. The alternative, Vulkan with GLSL plus a second renderer for the browser, gives more control but means two backends and two sets of shaders to keep equal.

To check first, with a small prototype of 1M nodes and 5M edges:

- What the WebGPU layer costs against plain Vulkan. If it is the bottleneck, plain Vulkan wins.
- Whether a Tauri window on Linux (WebKitGTK) has WebGPU. If not, the desktop app needs a native window or another shell.
- WebGL2 has no compute shaders or storage buffers, so that fallback needs culling on the CPU and a lower limit.

The renderer will need binary answers (rows, positions) instead of JSON, and a stream of changes. Rows only grow, so "what is new since row N" is a cheap question.

## Not there yet

- Windows: `os.hpp` and the socket in `main.cpp` are POSIX. macOS is untested, and `accept4` and `sigtimedwait` need replacing there.
- A live stream of changes, the network API, and authentication for it.
- Clusters, layouts and positions: they come with the renderer.
- Rows are never deleted, only marked. The log is never shortened.
- `snapshot` holds writers back while it writes; readers go on. See the numbers in BENCHMARKS.md.
