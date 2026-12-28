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
