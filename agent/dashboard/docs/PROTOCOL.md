# Protocol, version 1

Everything is little endian. The engine listens on the Unix socket `DIR/sock`.

A message, either way, is `u32 length`, `u8 kind`, 3 zero bytes, then `length` bytes. Each gets one reply, in order.

| Kind | From | Content |
|---|---|---|
| 0x01 | client | an event frame, at most 64 MiB |
| 0x02 | client | a question, at most 1 MiB |
| 0x03 | client | a view: `Ask` in `engine/src/scene.hpp`, 88 bytes, and up to 64 bytes of text: nodes whose names hold it are shown among the others. Its flags also move, hide, delete or focus the picked node, show all, undo, turn animation off or on, change the look, filter (findings, live, in scope, new), color by work done, go to the next match, and give osm a job on the picked node (`kJobs`). With `only`, this viewer gets one node and what is around it |
| 0x04 | client | what an agent does now: lines `n TYPE VALUE` (a node it works on) and `l TEXT` (a call), with tabs between. Never kept, and gone when the client hangs up |
| 0x05 | client | what osm says about nodes: lines `TYPE VALUE BITS GUARD SOFTWARE SYSTEM` with tabs between, the last three optional: the bits as in `scene.hpp` (live, in or out of the scope, looked at, tested, finding, new, gone, not responding), the firewall or CDN before it, what runs on it, its operating system. Replaces what was said about these nodes. Kept until the engine ends |
| 0x06 | client | which job has the user chosen? The answer (0x82) is `JOB TYPE VALUE` with tabs between, once, or empty. Only while somebody asks this do viewers offer it |
| 0x81 | engine | the frame is on disk and in the graph; `u64` length of the log |
| 0x82 | engine | the answer, JSON |
| 0x83 | engine | the scene for it: `SceneHead`, then spots, lines, links, live spots, words, text |
| 0xfe | engine | refused, and why. **Don't send it again**: it can't succeed |
| 0xff | engine | failed, and why. Send it again later |

## Event frame

```
u32 magic = 0x0146474f    "OGF" and the version, 1
u32 strings, records      counts
u32 bytes                 length of all strings together, padded to 8
u64 producer              a random number per producer
u64 seq                   from 1, growing
u32 length[strings]       padded to 8
bytes                     the strings, one after another, padded to 8
record[records]           40 bytes each
```

String 0 is empty. A string has at most 8192 bytes, a frame at most 16384 records. A frame counts as a whole or not at all.

**Repeats.** The engine keeps the highest `seq` of each producer and acknowledges a frame with that number or a lower one without applying it. So: send in order over one connection, and send again whatever was not acknowledged. Two senders at a time need two producer numbers.

A record is `u8 op, status, state, confidence`, then nine `u32`. All but the time are string numbers.

| Field | Node (1) | Edge (2) | Property (3) | Scan (4) | Evidence (5) | New node type (6) | New edge type (7) |
|---|---|---|---|---|---|---|---|
| `a_type` | type | source's type | node's type | | | | |
| `a` | value | source's value | node's value | name | ID | name | name |
| `b_type` | | target's type | | | | | |
| `b` | | target's value | key | target | kind | category | |
| `rel` | | edge type | value | | where it is kept | | |
| `source` | who said it: a tool's name | same | same | | same | | |
| `scan` | the session | same | same | | same | | |
| `evidence` | evidence ID or empty | same | same | | | | |
| `time` | unix seconds, not 0 | same | same | same | same | same | same |

- `status`: 0 active, 1 removed, 2 refuted. For a scan: 0 running, 1 done, 2 failed.
- `state`: 0 observed, 1 inferred, 2 hypothesis. `confidence`: 0 to 100.
- An edge brings its two nodes along if they are new.
- An unknown type is refused, so that a typing error can't found a new one. A frame can bring its own types with ops 6 and 7, before the records that use them.

How the events of the specification map to records:

| Event | Record |
|---|---|
| `node.discovered`, `node.updated` | node; what changes is a property |
| `node.removed` | node with status 1 |
| `edge.discovered`, `edge.updated` | edge |
| `scan.started`, `scan.completed` | scan with status 0; 1 or 2 |
| `finding.discovered` | node `security_finding`, `vulnerability` or `misconfiguration`, and an `AFFECTED_BY` edge from the asset |
| `evidence.created` | evidence. The content is the producer's to store; the engine keeps the reference |

## Questions

A question is a list of words, each `u32 length` and bytes: the question, then keys and values. An argument the engine doesn't know is an error, never ignored.

| Question | Arguments | Answers |
|---|---|---|
| `stats`, `types`, `scans` | | counts; known types; scans, newest first |
| `node` | node, `limit` | all about one node: statements, properties with their history, edges, changes |
| `neighbors` | node, `depth` (1), `dir` = out, in, both; `rel`, `to_type`: lists; `status` = active, any; `limit` | nodes and edges around it |
| `search` | `text`, `type`: list, `limit` | values that hold the text, in any case; exact ones first |
| `nodes`, `edges` | `type`: list, `source`, `scan`, `since`, `until`, `status`, `state` (also `unverified`), `min_confidence`, `evidence` = yes, no; `limit`, `after` | rows that pass; `next` is the `after` of the next page, 0 at the end |
| `diff` | `from`, `to`: scans; `limit` | what is new, what was not seen again, what changed |
| `shared` | node, `via`: list of types, `limit` | what else uses its addresses, networks and certificates |
| `risky_tech` | `limit` | technologies of assets with findings |
| `evidence` | `id` | where an evidence is kept |

*node* is `id` (16 hex digits), or `value` and perhaps `type`. A list is separated by commas. `limit` is 100, at most 10000. `more: true` says that something was left out.

`source` and `scan` in `nodes` and `edges`: `scan` finds everything that scan saw; `source` looks only at the source of the strongest statement.

The questions from the specification:

```sh
Q="osm-graph query DIR"
$Q neighbors value=example.com depth=2                          # what is connected to this domain?
$Q neighbors value=api.example.com to_type=api_endpoint,url     # which endpoints belong to this host?
$Q nodes scan=scan_002                                          # what did this scan find?
$Q diff from=scan_001 to=scan_002                               # what changed since the previous one?
$Q edges state=unverified                                       # what is not verified?
$Q shared value=api.example.com                                 # what shares its infrastructure?
$Q risky_tech                                                   # which technologies go with vulnerable assets?
```
