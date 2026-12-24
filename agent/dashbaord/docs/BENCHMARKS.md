# Benchmarks

One run per size, 2026-12-24, on an i9-14900K, 62 GB, NVMe, Linux 6.17, GCC 13.3 with CMake's Release flags. Other programs were running. Repeat with `build/graph-bench SIZE`; it prints one JSON line.

The graph is synthetic: domains, subdomains, addresses, ports, services, URLs, endpoints and findings, linked as recon links them, but to **random** parents. That is harder on the caches than real recon, where neighbors arrive together. Every record has a source, a scan and an evidence. `small` is 10k nodes and 50k edges, `medium` 100k and 500k, `large` 1M and 5M, `extreme` 5M and 10M, `stress` 10M and 30M.

## Taking events in

One thread, without `fsync` per frame. The generator's time is not counted.

| | small | medium | large | extreme | stress |
|---|---:|---:|---:|---:|---:|
| Ingest, records/s | 4,660,810 | 2,736,150 | 1,304,440 | 1,377,100 | 869,378 |
| Frame of 4096 records, p50 ms | 0.81 | 1.59 | 3.26 | 1.49 | 5.12 |
| Same, p99 ms | 1.06 | 3.76 | 8.11 | 10 | 13.5 |
| Same, slowest ms | 1.06 | 4.6 | 10.6 | 174 | 627 |
| Compaction of all edges, s | 0.00027 | 0.0036 | 0.047 | 0.19 | 0.85 |
| Snapshot, s (writers wait, readers don't) | 0.0075 | 0.049 | 0.48 | 2 | 3.7 |
| Start from the snapshot, ms | 0.34 | 0.35 | 0.36 | 0.45 | 2.44 |
| Start from the log alone, s | 0.017 | 0.21 | 4.18 | 11.2 | – |

## Memory

| | small | medium | large | extreme | stress |
|---|---:|---:|---:|---:|---:|
| Memory in use, MB | 7.74 | 51.4 | 493 | 1,329 | 3,458 |
| Bytes per node, without its text | 65.2 | 76.7 | 67.5 | 65.4 | 65.4 |
| Text per node | 33.3 | 34.6 | 36.3 | 37.4 | 37.7 |
| Bytes per edge | 60.7 | 51.5 | 49.4 | 49.4 | 52.2 |
| Evidence and scan history, per node or edge | 16 | 17.3 | 20.5 | 18.7 | 20.1 |
| Snapshot on disk, MB | 5.9 | 47.6 | 470 | 1,265 | 3,351 |
| Log on disk, MB | 4.45 | 53.6 | 597 | 1,318 | 3,864 |

After a start from the snapshot the process itself holds about 3 MB; the rest is mapped and comes in as it is used.

## Questions, p99 in ms

In the engine, JSON included, without the socket. The snapshot was in the page cache.

| | small | medium | large | extreme | stress |
|---|---:|---:|---:|---:|---:|
| One node with everything | 0.039 | 0.062 | 0.22 | 0.79 | 4.14 |
| Neighbors, depth 1 | 0.05 | 0.064 | 0.075 | 0.041 | 0.42 |
| Neighbors, depth 3, up to 1000 nodes | 1.44 | 1.48 | 1.47 | 1.96 | 2.1 |
| Search, a whole name | 0.005 | 0.016 | 0.086 | 0.53 | 1.78 |
| Search, 14 letters out of a URL | 0.013 | 0.11 | 0.36 | 1.21 | 2.17 |
| Search, a word in very many values | 0.17 | 0.7 | 0.7 | 0.77 | 0.71 |
| Search, no match | 0.0013 | 0.0055 | 0.038 | 0.24 | 0.87 |
| Search, one letter, no match (reads everything) | 0.15 | 1.53 | 15 | 80.7 | 162 |
| Filter over all nodes | 0.007 | 0.053 | 0.55 | 2.55 | 5.33 |
| Shared infrastructure | 0.034 | 0.05 | 0.075 | 0.032 | 0.065 |
| Risky technologies | 0.025 | 0.38 | 4.54 | 9.55 | 39.2 |
| Comparison of two scans | 1.92 | 12.5 | 59.8 | 24.2 | 40 |

## Single updates, p99 in ms

| | small | medium | large | extreme | stress |
|---|---:|---:|---:|---:|---:|
| One asset and its link, then a question that shows it | 0.017 | 0.032 | 0.17 | 0.99 | 2.08 |
| One asset, while a client explores | 0.14 | 0.13 | 0.15 | 0.18 | 0.22 |
| The client's question meanwhile | 0.14 | 0.13 | 0.15 | 0.18 | 0.22 |
| One asset, synced to disk first | 1.18 | 1.28 | 1.36 | 1.19 | 1.36 |

## What the measurements changed

| Found | Change | Effect |
|---|---|---|
| Three busy readers starved the writer: glibc's shared lock prefers readers | readers and writers queue at one mutex first | the thread test went from 11.1 s to 0.06 s |
| Names looked up again for every record; each node lookup a chain of cache misses | names once per frame, lookups fetched 32 records at a time | `large`: 0.83M to 1.30M records/s |

## Open

- **Rare long frames.** One frame took 174 ms in `extreme` and one 627 ms in `stress`. Three more runs of 5M to 10M nodes with timers inside the frame showed at most 29 ms, all of it in applying. The cause is not known.
- **The search goal of 100 ms** holds for every kind of search up to 5M nodes. At 10M, one letter without a match reads every value and takes 160 ms.
- **`node` grows with the number of status changes**, because it reads all of them. An index per node would end that.
- The generator adds few properties, so SQLite's share is not measured. Neither is a start with a cold page cache, or a more modest computer.
- Rendering: there is no renderer yet, so there are no frame rates or GPU numbers.
