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

# Renderer prototype

1M nodes and 5M edges, one run per column, 2026-12-24. `graph-view 1000000:5000000 --bench NAME`. A frame is asked for 60 times a second, and timed until the GPU is done. Each cell: median ms / p99 ms / frames later than 16.7 ms.

| | RTX 4090, 1920x1080 | Intel UHD 770, 1920x1080 | Intel UHD 770, 3440x1440 | no GPU, 4 CPU threads, 1280x720 |
|---|---:|---:|---:|---:|
| everything | 0.12 / 0.94 / 0.0% | 7.99 / 8.29 / 0.0% | 9.84 / 14.62 / 0.0% | 8.07 / 10.35 / 0.0% |
| fly to a cluster | 0.67 / 2.92 / 0.0% | 8.15 / 16.17 / 0.6% | 8.38 / 14.65 / 0.0% | 13.05 / 18.63 / 2.8% |
| pan over it | 0.66 / 2.20 / 0.0% | 6.94 / 12.19 / 0.0% | 6.22 / 14.99 / 0.6% | 10.03 / 13.31 / 0.0% |
| fly to one host | 0.59 / 2.00 / 0.0% | 2.40 / 10.14 / 0.0% | 4.50 / 14.00 / 0.0% | 2.78 / 11.44 / 0.0% |
| pan among hosts | 0.43 / 1.86 / 0.0% | 1.50 / 2.26 / 0.0% | 2.98 / 7.47 / 0.0% | 1.41 / 2.72 / 0.0% |
| fly all the way out | 0.72 / 3.07 / 0.0% | 3.91 / 14.44 / 0.0% | 6.35 / 37.55 / 3.4% | 8.60 / 17.51 / 3.8% |

Drawing every edge instead takes about 0.4 s a frame on the 4090 and 2 s on the UHD 770 (measured on a twentieth of the edges, in batches).

- 32 MB of nodes on the GPU, at most 6 MB of edges per scene. About 650 MB of the computer's memory, nearly all of it the engine's graph. Layout: 0.4 s. A window where nothing moves uses no CPU.
- The last two columns were measured just before the last change, which draws fewer edges when the graph covers only a part of the screen.
- Repeats differ: before quality reacted at once, two equal runs of the last row on the UHD 770 at 3440x1440 had 15% and 2% late frames.
- The 4090 was also running a language model.
- These are from the prototype, which had the whole graph in the viewer. With scenes from the engine code, the UHD 770 at 1920x1080 gave the same: medians 1.1 to 7.6 ms, p99 up to 16.3 ms, at most 0.8% late.

# In the browser

The same graph behind a real engine, `osm -graph` and Chrome 159 without a window; 2026-12-24, one run each. Milliseconds between frames, median / p99; 16.7 is a 60 Hz screen's beat. A frame that comes after more than 25 ms missed a beat.

| | UHD 770, 1920x1080 | the same GPU, 1366x768, 2 slow cores, page slowed down 4 times | no GPU, 1366x768, 2 slow cores |
|---|---:|---:|---:|
| zoom in to one host | 16.7 / 16.8, none missed | 16.7 / 16.8, none missed | 50 / 83, 91% missed |
| drag among hosts | 16.7 / 16.8, none missed | 16.7 / 16.8, none missed | 16.7 / 33, 37% missed |
| zoom out | 16.7 / 16.8, 0.9% missed | 16.7 / 16.8, none missed | 50 / 100, 97% missed |
| drag a cluster | 16.7 / 16.8, none missed | 16.7 / 16.8, none missed | 50 / 83, 97% missed |

- "2 slow cores": Chrome, osm and the engine together on two of the i9-14900K's efficiency cores. That is still faster than an old laptop, and so is the GPU. **No old computer was tested.**
- Firefox 152: 17.1 ms median and p99 while zooming in.
- The tab: 17 MB of WebAssembly memory, 1 MB of script. The page is 95 KB. While zooming, about 25 MB of scenes a second go from the engine to it.
- The engine: 406 MB resident with 1M nodes and 5M edges.
