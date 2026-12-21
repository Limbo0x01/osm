# Roadmap

Order: NumPy reference → OSM-Micro → GPU backend → OSM-Mini → **corpus scale-up** → OSM-Research-100M
→ 300M (only if 100M results justify it) → 3B / 9B / 27B (planning only).

## Done so far

Phases 0–4 and the Phase 5 pilot (progress.md): 100M model, one pass over 196M tokens, val loss 1.83.

## Next (in this order)

1. **OSM-Bench v0** — without it, further training only optimizes loss on formulaic text. Start with
   machine-scorable tasks built from held-out (test-split) records: CWE classification from a CVE
   description, severity/vector prediction, ATT&CK technique identification, vulnerable-vs-fixed code.
   Score by comparing the model's likelihood of each candidate answer, per domain.
2. **Extended 100M run**: 2–3 more passes on v2 (about 20 min each on the 4090) until val flattens.
   Command: the pilot command in README.md with `--steps 18000`.
3. **Corpus v3**: defensive is 14% (target 30%). Missing entirely: Windows event logs, EDR telemetry, DFIR
   case write-ups, incident reports, malware behaviour reports. Also cap NVD (48% of the corpus is
   formulaic CVE text) and add math. Vulnerability-fix commit pairs would add real code reasoning.
4. Decide on 300M only after 1–3: it needs the 100M model to plateau and a benchmark to show it.

## Evaluation (not started)

Only LM metrics exist today (val/test loss, perplexity, next-token accuracy, per domain). OSM-Bench record format: one JSON record per task with task id, security domain, task type, difficulty, input
artifacts, expected answer, ground truth, supporting evidence, scoring method, source provenance and
contamination status; machine-verifiable answers preferred; per-domain scores, never only an aggregate.
It needs a held-out source set that the corpus pipeline is forbidden to ingest.

## Later

- **Agent clipboard (parked 2026-12-21, v0.2.20):** left click selects, right click
  copies; works in tmux/pty tests, still not on the real terminal. Plan, hypotheses
  and acceptance in `agent/docs/clipboard.md` — diagnose first, then fix the winner.
- Generation KV cache; document-boundary-aware attention masks (optional).
- Instruction tuning, security-reasoning specialization, preference optimization, tool use (stages B–E).
- 300M: only if the 100M loss/benchmark curves show the model, not the data, is the limit.
- 3B/9B/27B: multi-GPU. Weights + grads + AdamW state alone are ~44 / 133 / 404 GiB in float32
  (`scripts/count_parameters.py`), before activations — distributed training, sharded optimizer
  state and a much larger corpus are prerequisites. Nothing is implemented for this yet.
