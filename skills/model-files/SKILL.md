---
name: model-files
description: "Model files from strangers that run code when loaded: pickle, PyTorch, Keras, configs, trust_remote_code. Use when an app loads .pt, .pth, .ckpt, .pkl, .joblib, .h5, .keras, .nemo or a hub model that a user can choose."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Model files that run code

Loading is running for many formats. Two questions: can a stranger choose or change the file, and does the loader run what is in it?

Which formats
- pickle inside: .pkl .joblib .pt .pth .ckpt .bin, numpy with allow_pickle=True. Runs at load.
- torch.load(weights_only=True) is the safe way, but only from PyTorch 2.6.0 (CVE-2025-32434).
- Keras: Lambda layers carry code (before 2.13: CVE-2024-3660). .keras config.json could name any Python function even with safe_mode=True before 3.8.0 (CVE-2025-1550). Old .h5 files too.
- from_pretrained(..., trust_remote_code=True) runs the repository's Python.
- Configs: hydra.utils.instantiate on a config or on metadata calls whatever _target_ names, also beside a harmless safetensors file.
- safetensors and GGUF hold numbers only. The code that reads them can still have bugs, and GGUF carries a chat template: is it rendered in a sandbox?

In code
grep -rnE 'torch\.load|pickle\.load|joblib\.load|load_model|trust_remote_code|instantiate\(|allow_pickle' --include='*.py' .
Then go back from each: does the path come from an upload, a model name in the request, a bucket others write, a hub name without a fixed revision?

Look into a file without loading it
- python3 -m zipfile -l model.pt ; python3 -m pickletools data.pkl | grep -E 'GLOBAL|REDUCE|STACK_GLOBAL'      os, subprocess, builtins, runpy = bad. Or fickling, picklescan, modelscan. They miss things: "nothing found" is not "safe".

Test (lab, or with leave)
A file whose load only writes a marker or calls your address. In which process, with which rights and keys does it run? That is the impact: training machines often hold cloud logins.

Proof: the marker or the call, the loader's line, and how the stranger gets his file there.
Do not report: "uses pickle" for a file that only the owner writes.
Fix: safetensors, weights_only with a current PyTorch, fixed revisions and hashes, loading in a box without network and keys.
