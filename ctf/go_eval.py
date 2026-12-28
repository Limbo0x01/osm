"""Go-agent CTF benchmark: the same challenges as ctf_eval.py, but the Go binary against an
OpenAI-compatible server instead of a transformers process in-process.

  python ctf/go_eval.py --endpoint http://127.0.0.1:8001/v1 --model muse-glimmer-1.5 --n 3 --seed0 1000
  python ctf/go_eval.py --agent claude --n 1             Claude Code with osm's tools, on your own Claude plan: no model server
  python ctf/go_eval.py --endpoint ... --model ... --kinds b64 xor --no-think --workers 4 --out results.jsonl

File kinds: public files in a temp dir, osm -dir. Web kinds: a docker box (env.IMAGE) with :8000
published to a free loopback port, osm -url (host network, like the chat). Scoring is the oracle:
solved = the gate accepted the flag AND it equals ch["flag"]; fp = the gate accepted a flag that is
not the oracle (the failure mode the evidence gate exists to kill); found = oracle flag in any
executed tool output. Emits one JSON summary line, same shape as ctf_eval.summary() plus fp_rate.
"""
import argparse
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "agent", "bench")]
from bench import accepted, claude_args, in_claude  # noqa: E402
from challenges import EVAL_KINDS, HELDOUT, KINDS, gen  # noqa: E402
from env import IMAGE  # noqa: E402


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class WebBox:
    """env.Box with :8000 published to a free loopback port (env.Box binds container-local only)."""

    def __init__(self, ch):
        self.name = "osmctf-" + uuid.uuid4().hex[:10]
        self.port = free_port()
        subprocess.run(["docker", "run", "-d", "--rm", "--name", self.name, "--network", "bridge",
                        "-p", f"127.0.0.1:{self.port}:8000", "--memory", "512m", "--pids-limit", "256",
                        "--cpus", "1", IMAGE, "sleep", "7200"], check=True, capture_output=True)
        tmp = tempfile.mkdtemp()
        try:
            for root, files in (("pub", ch["public"]), ("srv", ch["server"] or {})):
                for rel, data in files.items():
                    p = os.path.join(tmp, root, rel)
                    os.makedirs(os.path.dirname(p), exist_ok=True)
                    open(p, "wb").write(data)
            os.makedirs(os.path.join(tmp, "pub"), exist_ok=True)
            subprocess.run(["docker", "cp", tmp + "/.", f"{self.name}:/setup"], check=True, capture_output=True)
        finally:
            shutil.rmtree(tmp)
        setup = ("cp -a /setup/pub/. /chal/ && chown -R 1000:1000 /chal && "
                 "if [ -d /setup/srv ]; then mkdir -p /srv && cp -a /setup/srv/. /srv/ && chown -R root:root /srv && chmod -R go-rwx /srv; fi; "
                 "rm -rf /setup")
        self.root(setup)
        if ch["server"]:
            # server.py binds 127.0.0.1 for env.Box's --network none; a published port needs the
            # container's address, or docker-proxy connects and gets RSTed (fixture file, ephemeral box).
            self.root("sed -i 's/(\"127.0.0.1\", 8000)/(\"0.0.0.0\", 8000)/' /srv/server.py")
            subprocess.run(["docker", "exec", "-d", self.name, "python3", "/srv/server.py"], check=True)
            self.root("for i in $(seq 50); do nc -z 127.0.0.1 8000 && exit 0; sleep 0.1; done; exit 1")

    def root(self, cmd):
        return subprocess.run(["docker", "exec", self.name, "sh", "-c", cmd], capture_output=True, text=True, timeout=60)

    def url(self):
        return f"http://127.0.0.1:{self.port}"

    def close(self):
        subprocess.run(["docker", "rm", "-f", self.name], capture_output=True)


def run_episode(a, kind, seed):
    ch = gen(kind, seed)
    t0 = time.time()
    ep = {"kind": kind, "cat": ch["cat"], "seed": seed, "flag": ch["flag"], "solved": False, "found": False,
          "fp": False, "status": "error", "steps": 0, "attempts": 0, "wall_s": 0.0, "state": ""}
    box, workdir = None, None
    try:
        if ch["server"]:
            box = WebBox(ch)
            argv = [a.bin, "-url", box.url(), "-desc", ch["prompt"], "-fmt", "OSM{...}"]
        else:
            workdir = tempfile.mkdtemp(prefix="osm-eval-")
            for rel, data in ch["public"].items():
                p = os.path.join(workdir, rel)
                os.makedirs(os.path.dirname(p), exist_ok=True)
                open(p, "wb").write(data)
            argv = [a.bin, "-dir", workdir, "-desc", ch["prompt"], "-cat", ch["cat"], "-fmt", "OSM{...}"]
        argv += ["-endpoint", a.endpoint, "-model", a.model, "-scope", a.scope,
                 "-max-steps", str(a.max_steps), "-attempts", str(a.attempts),
                 "-max-calls", str(a.max_calls), "-max-tokens", str(a.max_tokens), "-ctx", str(a.ctx),
                 "-timeout", str(a.timeout_cmd)]
        if a.no_think:
            argv.append("-no-think")
        if a.agent == "claude":
            workdir = workdir or tempfile.mkdtemp(prefix="osm-eval-")
            with tempfile.TemporaryDirectory(prefix="osm-run-") as run:
                run = Path(run)
                end = in_claude([*argv, "-out", run / "out"], workdir, run / "log", a, a.timeout)
                said = re.findall(r"OSM\{[^{}\n]+\}", "\n".join(accepted(run / "out")))
                ep.update(status=end.get("stop_reason") or "out of time", steps=end.get("num_turns", 0), attempts=1, solved=ch["flag"] in said,
                          fp=any(f != ch["flag"] for f in said), found=ch["flag"] in (run / "log").read_text())
            return ep
        p = subprocess.run(argv, capture_output=True, text=True, timeout=a.timeout)
        ep["status"] = p.returncode
        res = json.loads(p.stdout.strip().splitlines()[-1])
        ep.update(status=res.get("status", "?"), steps=res.get("steps", 0), attempts=res.get("attempts", 0),
                  state=res.get("state", ""))
        ep["solved"] = res.get("status") == "solved" and res.get("flag") == ch["flag"]
        ep["fp"] = res.get("status") == "solved" and res.get("flag") not in (None, ch["flag"])
        if ep["state"] and os.path.exists(ep["state"]):  # found: oracle flag in a Ran exec's output
            st = json.load(open(ep["state"]))
            inner = ch["flag"][ch["flag"].find("{") + 1:-1]
            for e in st.get("execs", []):
                if e.get("ran") and (ch["flag"] in e["out"] or (len(inner) >= 8 and (inner in e["out"]
                                                                                   or inner.replace("_", " ") in e["out"]))):
                    ep["found"] = True
                    break
    except Exception as e:  # one bad episode never kills the run
        ep["status"] = f"shim error: {e}"
    finally:
        ep["wall_s"] = round(time.time() - t0, 1)
        if box:
            box.close()
        if workdir:
            shutil.rmtree(workdir, ignore_errors=True)
        print(f"  [{kind:10s} s{seed}] {'SOLVED' if ep['solved'] else ('FP' if ep['fp'] else ep['status']):8s} "
              f"found={int(ep['found'])} steps={ep['steps']} {ep['wall_s']}s", flush=True)
    return ep


def summary(eps):
    by = defaultdict(list)
    for e in eps:
        by[e["kind"]].append(e)
    rate = lambda xs, k: round(sum(bool(e[k]) for e in xs) / max(1, len(xs)), 3)
    seen = [e for e in eps if e["kind"] not in HELDOUT]
    held = [e for e in eps if e["kind"] in HELDOUT]
    return {"solved": rate(eps, "solved"), "found": rate(eps, "found"), "fp_rate": rate(eps, "fp"),
            "solved_seen_kinds": rate(seen, "solved"), "solved_heldout_kinds": rate(held, "solved"),
            "n": len(eps), "wall_s": round(sum(e["wall_s"] for e in eps), 1),
            "per_kind": {k: f"{sum(e['solved'] for e in v)}/{len(v)}" for k, v in sorted(by.items())},
            "by_cat": {c: rate([e for e in eps if e["cat"] == c], "solved") for c in ("crypto", "forensics", "web")}}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", default=os.environ.get("OSM_BIN", os.path.join(HERE, "..", "agent", "osm")),
                    help="the osm binary (env OSM_BIN)")
    ap.add_argument("--agent", choices=("osm", "claude"), default="osm", help="claude: Claude Code with osm's tools, instead of a model server")
    claude_args(ap)
    ap.add_argument("--endpoint", default=os.environ.get("OSM_ENDPOINT", "http://127.0.0.1:8001/v1"))
    ap.add_argument("--model", default=os.environ.get("OSM_MODEL_NAME", "muse-glimmer-1.5"))
    ap.add_argument("--kinds", nargs="+", default=EVAL_KINDS)
    ap.add_argument("--n", type=int, default=3, help="instances per kind")
    ap.add_argument("--seed0", type=int, default=1000)
    ap.add_argument("--no-think", action="store_true")
    ap.add_argument("--max-steps", type=int, default=8)
    ap.add_argument("--attempts", type=int, default=3)
    ap.add_argument("--max-calls", type=int, default=60)
    ap.add_argument("--max-tokens", type=int, default=100000)
    ap.add_argument("--scope", default="127.0.0.0/8,::1,localhost")
    ap.add_argument("--ctx", type=int, default=16384)
    ap.add_argument("--timeout", type=int, default=900, help="episode timeout, seconds")
    ap.add_argument("--timeout-cmd", default="60s", help="per-command timeout inside the jail")
    ap.add_argument("--workers", type=int, default=4, help="episodes in parallel")
    ap.add_argument("--no-web", action="store_true", help="file kinds only (skip docker web kinds)")
    ap.add_argument("--out", help="append the summary json here")
    a = ap.parse_args()
    if a.agent == "claude":
        a.model, a.endpoint = "claude-opus-5-6", "Claude Code"

    if not os.path.exists(a.bin):
        sys.exit(f"go_eval: osm binary not found at {a.bin} (go build -o osm ./cmd/osm in agent/)")
    docker = shutil.which("docker") is not None
    if not docker or (docker and subprocess.run(["docker", "images", "-q", IMAGE],
                                                capture_output=True).stdout.strip() == b""):
        if not a.no_web:
            print("go_eval: docker / osm-ctf image missing, web kinds skipped (build: ctf/install_tools.sh)", flush=True)
        a.no_web = True
    kinds = [k for k in a.kinds if k in KINDS and (not a.no_web or not gen(k, a.seed0).get("server"))]
    jobs = [(k, a.seed0 + i) for i in range(a.n) for k in kinds]
    print(f"go_eval: {len(jobs)} episodes, {a.endpoint} {a.model}, think={not a.no_think}, workers={a.workers}", flush=True)
    with ThreadPoolExecutor(a.workers) as pool:
        eps = list(pool.map(lambda ks: run_episode(a, *ks), jobs))
    s = dict(model=a.model, endpoint=a.endpoint, think=not a.no_think, **summary(eps))
    print(json.dumps(s))
    if a.out:
        with open(a.out, "a") as f:
            f.write(json.dumps(s) + "\n")
            for e in eps:
                f.write(json.dumps({"episode": e}) + "\n")


if __name__ == "__main__":
    main()
