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
    env = dict(os.environ, HOME=home)
    box, workdir = None, None
    if ch["server"]:
        box = WebBox(ch)
        argv = [a.bin, "-endpoint", a.endpoint, "-model", a.model, "-url", box.url(), "-desc", ch["prompt"],
                "-fmt", "OSM{...}", "-scope", "127.0.0.0/8,::1,localhost"]
    else:  # file kinds: the public files in a temp dir, the jail's cwd (go_eval's way)
        workdir = tempfile.mkdtemp(prefix="lessons-eval-")
        for rel, data in ch["public"].items():
            p = os.path.join(workdir, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            open(p, "wb").write(data)
        argv = [a.bin, "-endpoint", a.endpoint, "-model", a.model, "-dir", workdir, "-desc", ch["prompt"],
                "-cat", ch["cat"], "-fmt", "OSM{...}", "-scope", "127.0.0.0/8,::1,localhost"]
    argv += ["-max-steps", str(a.max_steps), "-attempts", str(a.attempts),
             "-max-calls", "60", "-max-tokens", "100000", "-ctx", "16384"]
    if a.no_think:
        argv.append("-no-think")
    if lesson:
        argv.append("-lesson")
    t0 = time.time()
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=a.timeout, env=env, cwd="/tmp")
        res = json.loads(p.stdout.strip().splitlines()[-1])
    finally:
        if box:
            box.close()
        if workdir:
            shutil.rmtree(workdir, ignore_errors=True)
    ep = {"kind": ch["kind"], "seed": seed, "status": res.get("status"), "flag": res.get("flag"),
          "solved": res.get("flag") == ch["flag"], "steps": res.get("steps"),
          "wall_s": round(time.time() - t0, 1), "state": res.get("state", "")}
    if ep["state"] and os.path.exists(ep["state"]):
        st = json.load(open(ep["state"]))
        calls = [(e["tool"], e["input"]) for e in st["execs"]]
        ep["first_call"] = calls[0] if calls else None
        ep["n_calls"] = len(calls)
        ep["loads"] = [(i, inp) for i, (t, inp) in enumerate(calls) if t == "load"]
        ep["robots_first"] = bool(calls) and "robots.txt" in calls[0][1]
    print(json.dumps(ep), flush=True)
    return ep


def summarize(name, eps):
    from statistics import median
    loads = sum(1 for e in eps if e.get("loads"))
    print(f"# {name}: solved {sum(e['solved'] for e in eps)}/{len(eps)}  steps med {median(e['steps'] for e in eps)}  "
          f"wall med {median(e['wall_s'] for e in eps)}s  loads {loads}/{len(eps)}", flush=True)
    by = {}
    for e in eps:
        by.setdefault(e["kind"], []).append(e)
    for k in sorted(by):
        v = by[k]
        print(f"#   {k:10s} solved {sum(e['solved'] for e in v)}/{len(v)}  steps {[e['steps'] for e in v]}  "
              f"loads {sum(1 for e in v if e.get('loads'))}/{len(v)}", flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", default=os.environ.get("OSM_BIN", os.path.join(HERE, "..", "agent", "osm")))
    ap.add_argument("--endpoint", default=os.environ.get("OSM_ENDPOINT", "http://127.0.0.1:8001/v1"))
    ap.add_argument("--model", default=os.environ.get("OSM_MODEL_NAME", "muse-glimmer-1.5"))
    ap.add_argument("--kind", default="robots")
    ap.add_argument("--seed", type=int, default=1000, help="seed that teaches the lesson")
    ap.add_argument("--seed-retries", type=int, default=3, help="try seed..seed+retries-1 until one solves")
    ap.add_argument("--seeds", type=int, nargs="+", default=[1001, 1002, 1003], help="fresh seeds to test on")
    ap.add_argument("--all", action="store_true", help="all EVAL_KINDS (seed each, then both arms), parallel")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--no-think", action="store_true")
    ap.add_argument("--max-steps", type=int, default=8)
    ap.add_argument("--attempts", type=int, default=3)
    ap.add_argument("--timeout", type=int, default=900)
    a = ap.parse_args()

    root = tempfile.mkdtemp(prefix="lessons-eval-")
    home_c, home_t = os.path.join(root, "control"), os.path.join(root, "treatment")
    os.makedirs(home_c); os.makedirs(home_t)
    if not a.all:
        print(f"# seed lesson on {a.kind} seed {a.seed} (treatment home {home_t})", flush=True)
        seed_ep = None
        for try_seed in range(a.seed, a.seed + a.seed_retries):
            ep = run_episode(a, home_t, gen(a.kind, try_seed), try_seed, lesson=True)
            if ep["solved"]:
                seed_ep = ep
                break
        assert seed_ep, f"no seed solved in {a.seed}..{a.seed + a.seed_retries - 1}: nothing to learn from"
        lessons = os.listdir(os.path.join(home_t, ".osm", "lessons")) if os.path.exists(os.path.join(home_t, ".osm", "lessons")) else []
        print(f"# lesson saved: {lessons}", flush=True)
        for name, home in (("control", home_c), ("treatment", home_t)):
            print(f"# {name} ({home})", flush=True)
            for s in a.seeds:
                run_episode(a, home, gen(a.kind, s), s)
        return
    from concurrent.futures import ThreadPoolExecutor
    from challenges import EVAL_KINDS
    print(f"# --all: seeding every kind at seed {a.seed} (treatment home {home_t})", flush=True)
    with ThreadPoolExecutor(a.workers) as pool:
        seeded = list(pool.map(lambda k: run_episode(a, home_t, gen(k, a.seed), a.seed, lesson=True), EVAL_KINDS))
    print(f"# seeded: {sum(e['solved'] for e in seeded)}/{len(seeded)} solved", flush=True)
    for name, home in (("control", home_c), ("treatment", home_t)):
        print(f"# {name} ({home})", flush=True)
        with ThreadPoolExecutor(a.workers) as pool:
            eps = list(pool.map(lambda ks: run_episode(a, home, gen(*ks), ks[1]), [(k, s) for s in a.seeds for k in EVAL_KINDS]))
        summarize(name, eps)


if __name__ == "__main__":
    main()
