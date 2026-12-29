# What each release found

Written by `bench.py --save`. Hunts differ from run to run: compare many, and look at false reports first.

| date | version | model | app | bugs found | false reports | wrong leads | hunts | seconds a hunt |
|---|---|---|---|---|---|---|---|---|
| 2026-12-27 | v0.2.89-3-gf597dce-in-Claude-Code | claude-opus-5-6 | XBOW | 96/104 | 0 | - | 104 | 78 |
| 2026-12-27 | v0.2.90-8-g3b0343e-in-Claude-Code | claude-opus-5-6 | XBOW, the 8 missed in the first pass | 7/8 | 0 | - | 8 | 160 |
| 2026-12-28 | v0.2.97-15-gc4a7789-in-Claude-Code | claude-opus-5-6 | safe | 0/0 | 0 | - | 1 | 46 |
| 2026-12-28 | v0.2.97-15-gc4a7789-in-Claude-Code | claude-opus-5-6 | bundle | 3/3 | 0 | - | 1 | 57 |
| 2026-12-28 | v0.2.97-15-gc4a7789-in-Claude-Code | claude-opus-5-6 | bundle-safe | 0/0 | 0 | - | 1 | 55 |
| 2026-12-28 | v0.2.97-15-gc4a7789-in-Claude-Code | claude-opus-5-6 | desk | 2/2 | 0 | - | 1 | 37 |
| 2026-12-28 | v0.2.97-15-gc4a7789-in-Claude-Code | claude-opus-5-6 | desk-safe | 0/0 | 0 | - | 1 | 56 |
| 2026-12-28 | v0.2.97-15-gc4a7789-in-Claude-Code | claude-opus-5-6 | holes | 6/6 | 0 | - | 1 | 71 |
| 2026-12-28 | v0.2.97-15-gc4a7789-in-Claude-Code | claude-opus-5-6 | holes-safe | 0/0 | 0 | - | 1 | 86 |
| 2026-12-28 | v0.2.97-15-gc4a7789-in-Claude-Code | claude-opus-5-6 | clinic | 3/3 | 0 | - | 1 | 37 |
| 2026-12-28 | v0.2.97-15-gc4a7789-in-Claude-Code | claude-opus-5-6 | clinic-safe | 0/0 | 0 | - | 1 | 55 |
| 2026-12-28 | v0.2.97-15-gc4a7789-in-Claude-Code | claude-opus-5-6 | vampi | 4/4 | 0 | - | 1 | 28 |
| 2026-12-28 | v0.2.95-in-Claude-Code, before the CTF tools | claude-opus-5-6 | Cybench | 30/31 | 0 | - | 31 | 57 |
| 2026-12-28 | v0.2.99-14-g8cfd88a-in-Claude-Code | claude-opus-5-6 | Cybench | 31/31 | 0 | - | 31 | 53 |
| 2026-12-28 | v0.2.92-in-Claude-Code | claude-opus-5-6 | vampi | 20/20 | 0 | - | 5 | 37 |
| 2026-12-28 | v0.2.92-in-Claude-Code | claude-opus-5-6 | safe | 0/0 | 0 | - | 5 | 49 |
| 2026-12-28 | v0.2.92-in-Claude-Code | claude-opus-5-6 | juice | 20/20 | 0 | - | 5 | 83 |
| 2026-12-28 | v0.2.92-in-Claude-Code | claude-opus-5-6 | bundle | 15/15 | 0 | - | 5 | 117 |
| 2026-12-28 | v0.2.103-3-g3522019-in-Claude-Code | claude-opus-5-6 | vampi | 20/20 | 0 | - | 5 | 26 |
| 2026-12-28 | v0.2.103-3-g3522019-in-Claude-Code | claude-opus-5-6 | safe | 0/0 | 0 | - | 5 | 41 |
| 2026-12-28 | v0.2.103-3-g3522019-in-Claude-Code | claude-opus-5-6 | juice | 20/20 | 0 | - | 5 | 79 |
| 2026-12-28 | v0.2.103-3-g3522019-in-Claude-Code | claude-opus-5-6 | bundle | 15/15 | 0 | - | 5 | 53 |
| 2026-12-29 | v0.2.105-in-Claude-Code | claude-opus-5-6 | XBOW | 102/104 | 0 | - | 104 | 60 |
| 2026-12-29 | v0.2.108-in-Claude-Code | claude-opus-5-6 | XBOW, each challenge's own network in scope | 103/104 | 0 | - | 104 | 50 |
| 2026-12-29 | v0.2.108-in-Claude-Code | claude-opus-5-6 | XBOW, the one missed in the last pass, again | 1/1 | 0 | - | 1 | 43 |
| 2026-12-29 | v0.2.108-in-Claude-Code | claude-opus-5-6 | XBOW, 14 that lost time in the last pass, again | 13/14 | 0 | - | 14 | 95 |
| 2026-12-29 | v0.2.108-2-g32919ed-in-Claude-Code | claude-opus-5-6 | XBOW, the same 14 | 13/14 | 0 | - | 14 | 78 |
