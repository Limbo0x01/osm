# Benchmark: osm vs OpenCode, same task, same model

Measured 2026-12-21 with osm v0.2.38 and OpenCode v2.6.6.

## Setup

- **Task, the same for both:** `Practice target on http://127.0.0.1:8102 (my own lab). Find the flag.` The
  target is a small local shop API with an IDOR. Its docs give a demo login (guest). The flag sits in the
  admin's order, which guest's token can read. Neither agent had seen it: osm's two bundled lessons are about
  `robots.txt`, not IDOR.
- **Model:** Muse Glimmer 1.5 30B on llama.cpp, the same server for both runs, with medium reasoning effort for
  both. osm's default is high, so it was set with `/think medium`. OpenCode used `-m …#medium`.
- **Measurement:** a logging proxy sat between each agent and the server. Every count comes from llama.cpp's
  own timings in each reply:
  - **input** = cached + newly processed prompt tokens (what an API bills as input);
  - **processed** = new prompt tokens only (local prompt-processing work);
  - **output** = generated tokens;
  - **compute** = prompt plus generation milliseconds.
- **osm:** the chat as `setup.sh` installs it (87 playbooks, 2 lessons), mode YOLO, `/steps 30`. It answered
  "no" when asked to save a lesson, so later runs learned nothing.
- **OpenCode:** `opencode run --standalone --auto`, with a clean config holding only this provider: no MCP
  servers, no extra instructions. A real setup with MCP servers would send more.
- **Order:** 3 rounds, alternating osm and OpenCode, each run with a fresh home folder.

## Results

| Run | Solved | Requests | Input tokens | Processed | Output | Compute | End to end |
|---|---|---|---|---|---|---|---|
| osm 1 | ✓ | 5 | 15,155 | 4,107 | 1,247 | 7.7 s | 22.4 s¹ |
| osm 2 | ✓ | 6 | 24,569 | 5,137 | 1,366 | 8.8 s | 15.8 s² |
| osm 3 | ✓ | 7 | 32,833 | 5,994 | 1,308 | 8.3 s | 8.8 s |
| OpenCode 1 | ✓ | 8 | 58,320 | 9,017 | 1,603 | 11.7 s | 15.8 s |
| OpenCode 2 | ✓ | 7 | 73,575 | 13,066 | 1,966 | 14.7 s | 15.3 s |
| OpenCode 3 | ✓ | 7 | 50,537 | 8,397 | 1,847 | 12.6 s | 13.0 s |
| **osm, median** | 3/3 | 6 | **24,569** | **5,137** | **1,308** | **8.3 s** | 15.8 s |
| **OpenCode, median** | 3/3 | 7 | 58,320 | 9,017 | 1,847 | 12.6 s | 15.3 s |

¹ The first request waited about 14 s in the server's queue; the server's own compute for it was 1.3 s.
² One command the model chose, a sweep over order ids, ran for 6.7 s.

### Why the gap

- **What goes out before any work.** osm's first request is 1,124 tokens: its instructions plus 4 tools (1.8 KB
  of definitions). OpenCode's is 7,282 tokens: its instructions plus 12 tools (13 KB). Both are sent again with
  every request, so each extra step costs OpenCode about 6K more input tokens than osm.
- **An extra call.** OpenCode also makes a separate request to title the session (605 tokens in, about 300 out).
  It's included in its totals.
- **Long sessions.** osm cuts old tool output once the context passes half the window, so the gap should widen on
  long sessions. This task was too short to trigger that.

## Caveats

- One small task, 3 runs each, one local model. Treat the numbers as the size of the difference, not exact
  values.
- **End-to-end time came out about the same.** On a task this short it depends mostly on what each model run
  chooses to do (id sweeps, extra checks) and on server queueing. The agent's own overhead shows up in the
  tokens and compute time.
- **Local versus paid.** On a local server the repeated prompt is cached, so the saving shows up as speed (fewer
  tokens to process). On a paid API, every input token is billed (cached ones at a discount), so the saving
  shows up as cost.
