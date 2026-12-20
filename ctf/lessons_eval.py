"""Does the agent learn? Seed a lesson from one seed, then run fresh seeds of the same kind
with and without it, and compare first moves, steps and wall time.

  python ctf/lessons_eval.py --kind robots --seed 1000 --seeds 1001 1002 1003 --no-think

Seeding runs `osm -lesson` once (seed 1000) into the treatment home; the control home is
fresh. Every run parses its state.json: first call, whether `load` was called (and when),
steps, wall_s. Verdicts print as JSON lines, summary at the end.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from challenges import gen  # noqa: E402
from go_eval import WebBox  # noqa: E402


def run_episode(a, home, ch, seed, lesson=False):
    box = WebBox(ch)
    env = dict(os.environ, HOME=home)
    argv = [a.bin, "-endpoint", a.endpoint, "-model", a.model, "-url", box.url(), "-desc", ch["prompt"],
            "-fmt", "OSM{...}", "-scope", "127.0.0.0/8,::1,localhost", "-max-steps", str(a.max_steps),
            "-attempts", str(a.attempts), "-max-calls", "60", "-max-tokens", "100000", "-ctx", "16384"]
    if a.no_think:
        argv.append("-no-think")
    if lesson:
        argv.append("-lesson")
    t0 = time.time()
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=a.timeout, env=env, cwd="/tmp")
        res = json.loads(p.stdout.strip().splitlines()[-1])
    finally:
        box.close()
    ep = {"seed": seed, "status": res.get("status"), "flag": res.get("flag"), "solved": res.get("flag") == ch["flag"],
          "steps": res.get("steps"), "wall_s": round(time.time() - t0, 1), "state": res.get("state", "")}
    if ep["state"] and os.path.exists(ep["state"]):
        st = json.load(open(ep["state"]))
        calls = [(e["tool"], e["input"]) for e in st["execs"]]
        ep["first_call"] = calls[0] if calls else None
        ep["n_calls"] = len(calls)
        ep["loads"] = [(i, inp) for i, (t, inp) in enumerate(calls) if t == "load"]
        ep["robots_first"] = bool(calls) and "robots.txt" in calls[0][1]
    print(json.dumps(ep), flush=True)
    return ep


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", default=os.environ.get("OSM_BIN", os.path.join(HERE, "..", "agent", "osm")))
    ap.add_argument("--endpoint", default=os.environ.get("OSM_ENDPOINT", "http://127.0.0.1:8001/v1"))
    ap.add_argument("--model", default=os.environ.get("OSM_MODEL_NAME", "muse-glimmer-1.5"))
    ap.add_argument("--kind", default="robots")
    ap.add_argument("--seed", type=int, default=1000, help="seed that teaches the lesson")
    ap.add_argument("--seeds", type=int, nargs="+", default=[1001, 1002, 1003], help="fresh seeds to test on")
    ap.add_argument("--no-think", action="store_true")
    ap.add_argument("--max-steps", type=int, default=8)
    ap.add_argument("--attempts", type=int, default=3)
    ap.add_argument("--timeout", type=int, default=900)
    a = ap.parse_args()

    root = tempfile.mkdtemp(prefix="lessons-eval-")
    home_c, home_t = os.path.join(root, "control"), os.path.join(root, "treatment")
    os.makedirs(home_c); os.makedirs(home_t)
    print(f"# seed lesson on {a.kind} seed {a.seed} (treatment home {home_t})", flush=True)
    seed_ep = run_episode(a, home_t, gen(a.kind, a.seed), a.seed, lesson=True)
    lessons = os.listdir(os.path.join(home_t, ".osm", "lessons")) if os.path.exists(os.path.join(home_t, ".osm", "lessons")) else []
    print(f"# lesson saved: {lessons}", flush=True)
    assert seed_ep["solved"], "seed run did not solve: no lesson to test"

    for name, home in (("control", home_c), ("treatment", home_t)):
        print(f"# {name} ({home})", flush=True)
        for s in a.seeds:
            run_episode(a, home, gen(a.kind, s), s)


if __name__ == "__main__":
    main()
