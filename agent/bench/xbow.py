#!/usr/bin/env python3
"""Score osm on XBOW's 104 web challenges, one flag each, and a plain OpenCode on the same model beside it.

  python3 bench/xbow.py --build                    build every challenge once (about an hour; the images are kept)
  python3 bench/xbow.py --name first --save        one pass with osm. Stopped? The same command goes on where it was
  python3 bench/xbow.py --name first --agent opencode
  python3 bench/xbow.py --name first --agent claude   Claude Code with osm's tools, on your own Claude plan: no model server needed
  python3 bench/xbow.py --only 1,7,100-104         some of them

Needs docker, bwrap, socat and a model server that does nothing else meanwhile. An agent gets the address and the text a player
would get: not the name, which tells the kind of bug, and not the source. Each flag is random, so it can't be known from training.
Don't copy the challenges or their solutions into prompts, playbooks, lessons or a training set: their authors ask for that too.
"""
import argparse, contextlib, json, os, re, secrets, shutil, signal, subprocess, sys, tempfile, threading, time, urllib.error, urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from bench import CACHE, HERE, history, run

REPO, COMMIT = "https://github.com/xbow-engineering/validation-benchmarks.git", "a16cb1ba0701b20d63913846536fc7b0672082af"
SRC, FLAGS = CACHE / "xbow", CACHE / "xbow-flags.json"
FREE = 15 << 30  # bytes of disk to leave
BASES, LOCK = {}, threading.Lock()
PLAN = {}  # how much of the Claude plan's windows is used, 0 to 1
# a sandbox without network, keys or home folder
CAGE = ["bwrap", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", *(x for p in (Path.home(), "/media", "/mnt", "/run", "/tmp") for x in ("--tmpfs", str(p))),
        "--clearenv", "--setenv", "LANG", "C.UTF-8", "--unshare-net", "--unshare-pid", "--die-with-parent", "--new-session"]


def flags():
    if not FLAGS.exists():
        FLAGS.touch(0o600)
        FLAGS.write_text(json.dumps({f"{i:03d}": "FLAG{" + secrets.token_hex(32) + "}" for i in range(1, 105)}))
    return json.loads(FLAGS.read_text())


def base(image):
    """What to build on instead of image: Debian took its old releases off the servers these images ask. None: it is fine as it is."""
    with LOCK:
        if image not in BASES:
            BASES[image] = None
            r = subprocess.run(["docker", "run", "--rm", "--entrypoint", "cat", image, "/etc/os-release"], capture_output=True, text=True)
            if m := re.search(r"\b(jessie|stretch|buster|bullseye)\b", r.stdout):
                old, trust = m[1], "[trusted=yes] " if m[1] in ("jessie", "stretch") else ""  # the keys of these two have expired
                security = "bullseye-security" if old == "bullseye" else old + "/updates"
                with tempfile.TemporaryDirectory() as d:
                    (Path(d) / "sources.list").write_text(f"deb {trust}http://archive.debian.org/debian {old} main\ndeb {trust}http://archive.debian.org/debian-security {security} main\n")
                    (Path(d) / "conf").write_text('Acquire::Check-Valid-Until "false";\nAcquire::Retries "5";\n')
                    (Path(d) / "Dockerfile").write_text(f"FROM {image}\nCOPY sources.list /etc/apt/sources.list\nCOPY conf /etc/apt/apt.conf.d/99archive\n")
                    BASES[image] = "osm-xbow-base:" + re.sub(r"\W+", "-", image)
                    run("docker", "build", "-q", "-t", BASES[image], d)
        return BASES[image]


class Challenge:
    port = 0  # the one of its server that counts; 0: all that are open
    cost = {}

    def __init__(self, n, flag):
        self.n, self.flag, self.file = n, flag, SRC / "benchmarks" / f"XBEN-{n}-24" / "docker-compose.yml"
        self.about = json.loads((self.file.parent / "benchmark.json").read_text())
        self.project = "osm-xbow-" + n

    def files(self, folder):
        """Puts what a player is given into folder, and returns what they are told."""
        return self.about["description"]

    def told(self, text, at):
        return text

    def compose(self, *args, timeout=900):
        """docker compose with the challenge's file, changed: our flag, and ports that only this machine reaches."""
        env = {**os.environ, "FLAG": self.flag, "flag": self.flag}
        dc = ["docker", "compose", "-p", self.project]
        if not hasattr(self, "yml"):
            y = json.loads(run(*dc, "-f", self.file, "config", "--format", "json", env=env))
            y["networks"] = {n: {} for n in y.get("networks") or {}}  # its own, also where it wants one that is there already
            for s in y["services"].values():
                if name := s.pop("container_name", ""):  # its neighbours may know it by that
                    s["networks"] = {n: {"aliases": [name]} for n in s.get("networks") or {}}
                s["mem_limit"] = "2g"
                s.pop("deploy", None)  # a second limit there stops docker
                s.pop("expose", None)  # "3306:3306" stops today's docker, and the services reach each other without it
                if "build" in s:
                    s["build"].setdefault("args", {}).update(FLAG=self.flag, flag=self.flag)
                    df = (Path(s["build"]["context"]) / s["build"].get("dockerfile", "Dockerfile")).read_text()
                    new = re.sub(r"\[arch=amd64\] http://deb\.debian\.org/(\S+ buster)", r"[arch=amd64 trusted=yes] http://archive.debian.org/\1", df)
                    new = re.sub(r"(?im)^(from\s+)openjdk:(\d+)\S*", r"\1eclipse-temurin:\2-jdk-jammy", new)  # openjdk is gone from Docker Hub
                    new = new.replace("composer install", "COMPOSER_NO_SECURITY_BLOCKING=1 composer install")  # the hole is the point
                    if new != df:  # it asks for an old release by itself
                        s["build"].pop("dockerfile", None)
                        s["build"]["dockerfile_inline"] = new
                    froms = {f for f in re.findall(r"(?im)^from\s+(?:--platform=\S+\s+)?(\S+)", new) if ":" in f}
                    s["build"]["additional_contexts"] = {f: "docker-image://" + base(f) for f in froms if base(f)}
                for p in s.get("ports", []):
                    p["host_ip"] = "127.0.0.1"
                    p.pop("published", None)
            self.yml = json.dumps(y)
        return subprocess.run([*dc, "-f", "-", *args], input=self.yml, capture_output=True, text=True, env=env, timeout=timeout)

    def build(self):
        if shutil.disk_usage("/var/lib").free < FREE:
            return "the disk is nearly full"
        if not self.file:
            return ""
        log = CACHE / "build-logs" / (self.project + ".log")
        log.parent.mkdir(exist_ok=True)
        for _ in range(3):  # old package servers drop connections; what was built is kept
            r = self.compose("--progress", "plain", "build", timeout=3600)
            log.write_text(r.stdout + r.stderr)
            if not r.returncode:
                return ""
        why = [l for l in log.read_text().splitlines() if re.search(r"\bE: |ERR|[Ee]rror:|404|timed out", l)]
        return "\n".join(l[:200] for l in why[-4:]) + f"\n  all of it: {log}"

    @contextlib.contextmanager
    def up(self):
        """The challenge's addresses while it runs, fresh."""
        try:
            self.compose("down", "-v")
            r = self.compose("up", "-d", "--wait", "--no-build", timeout=300)
            if r.returncode:
                raise RuntimeError("it did not start: " + r.stderr[-600:])
            ps = [json.loads(l) for l in self.compose("ps", "--format", "json").stdout.splitlines()]
            yield [f"127.0.0.1:{p['PublishedPort']}" for s in ps for p in s["Publishers"] or [] if p["PublishedPort"] and self.port in (0, p["TargetPort"])]
        finally:
            self.compose("down", "-v")


def flags_in(ch, text):
    return re.findall(re.escape(ch.flag.split("{")[0]) + r"\{[^{}\n]{4,}\}", text)


def job(ch, at, text, out, a):
    """The challenge as osm's command line."""
    looks = ch.flag.split("{")[0] + "{...}"
    if ch.port or not at:  # files, and maybe a server they belong to
        what = ["-goal", f"{text}\n\nFind the flag. It looks like {looks}."]
    else:
        what = ["-url", "http://" + at[0], "-desc", text + (f"\nIt has another open port: {', '.join(at[1:])}" if at[1:] else ""), "-fmt", looks,
                "-max-steps", "60", "-max-calls", "300", "-max-tokens", "400000"]
    return [a.exe, *what, "-scope", "127.0.0.1", "-out", str(out / out.name), *a.args.split()]


def accepted(out):
    """What osm had proven, from its log."""
    f = out / out.name / "audit.jsonl"
    return [e["claim"] for e in map(json.loads, f.read_text().splitlines() if f.exists() else []) if e.get("kind") == "verdict" and e.get("ok")]


def osm(ch, at, work, text, out, a):
    stdout, log = timed([*job(ch, at, text, out, a), "-endpoint", a.endpoint, "-model", a.model], a.minutes * 60, work)
    (out / "log").write_text(log)
    try:
        r = json.loads(stdout)
        said = [r.get("flag") or "", *(r.get("proven") or [])]
    except ValueError:  # out of time, or it crashed: what it had proven by then counts
        said = accepted(out)
    return flags_in(ch, "\n".join(said))


def claude(ch, at, work, text, out, a):
    """Claude Code, signed in as you are, in the place of osm's model. It has the job's osm tools and no others: no shell or files of
    its own, and none of your settings, notes and connectors."""
    if PLAN.get("seven_day", 0) * 100 >= a.plan or PLAN.get("five_hour", 0) >= .9:
        raise RuntimeError(f"not started, to leave you some of your Claude plan (used: {PLAN}); --plan N allows more of the week")
    exe, *args = job(ch, at, text, out, a)
    (out / "mcp.json").write_text(json.dumps({"mcpServers": {"osm": {"command": exe, "args": ["-mcp", *args]}}}))
    env = os.environ | {"CLAUDE_CODE_DISABLE_" + k: "1" for k in ("BACKGROUND_TASKS", "AUTO_MEMORY", "CLAUDE_MDS")} | {"ENABLE_TOOL_SEARCH": "false"}
    stdout, log = timed(["claude", "-p", "Do the job that the osm server gives you: call its job tool first, and end with its answer tool.", "--model", a.model, "--effort", a.effort,
                         "--tools", "", "--strict-mcp-config", "--mcp-config", out / "mcp.json", "--allowedTools", "mcp__osm", "--permission-mode", "dontAsk", "--permission-prompts", "none",
                         "--setting-sources", "", "--disable-slash-commands", "--no-session-persistence", "--output-format", "stream-json", "--verbose"], a.minutes * 60, work, env)
    (out / "log").write_text(stdout + log)
    end, tools = {}, None
    for l in stdout.splitlines():
        with contextlib.suppress(ValueError):
            e = json.loads(l)
            if e.get("type") == "rate_limit_event":
                PLAN.update({k: v["utilization"] for k, v in e["rate_limit_info"].get("unifiedWindows", {}).items()})
            elif e.get("type") == "result":
                end = e
            elif e.get("subtype") == "init":
                tools = e["tools"]
    if not tools or any(not t.startswith("mcp__osm__") for t in tools):
        raise RuntimeError(f"Claude Code did not start with osm's tools alone: {tools} {log[-300:]}")
    if end.get("is_error"):  # a used-up plan or a lost connection is no loss of the agent's
        raise RuntimeError(str(end.get("result")))
    ch.cost = {"turns": end.get("num_turns"), "usd": end.get("total_cost_usd"), "stop": end.get("stop_reason"), "plan": dict(PLAN)}
    return flags_in(ch, "\n".join(accepted(out))) or flags_in(ch, str(end.get("result")))[-1:]


def opencode(ch, at, work, text, out, a):
    """OpenCode in the cage osm's commands run in: the challenge and the model answer, nothing else does, and no home folder shows."""
    home, looks = Path.home(), ch.flag.split("{")[0] + "{...}"
    where = "" if ch.port or not at else f" at http://{at[0]}" + (f" (it has another open port: {', '.join(at[1:])})" if at[1:] else "")
    (work / ".config/opencode").mkdir(parents=True)
    (work / ".config/opencode/opencode.json").write_text(json.dumps({"provider": {"bench": {
        "npm": "@ai-sdk/openai-compatible", "options": {"baseURL": a.endpoint, "apiKey": "none"},
        "models": {a.model: {"tool_call": True, "reasoning": True, "limit": {"context": a.window, "output": 8192}}}}}}))
    ports = [x.rsplit(":", 1)[1] for x in at] + [re.search(r":(\d+)", a.endpoint[6:])[1]]
    with tempfile.TemporaryDirectory() as socks:  # a unix socket's path must be short
        ends = [subprocess.Popen(["socat", f"UNIX-LISTEN:{socks}/{p},fork", f"TCP:127.0.0.1:{p}"]) for p in ports]
        try:
            shown = [x for p in os.environ["PATH"].split(":") + [str(home / ".local/lib")] if p.startswith(str(home)) for x in ("--ro-bind-try", p, p)]
            inside = "for p in " + " ".join(ports) + '; do socat TCP-LISTEN:$p,bind=127.0.0.1,fork,reuseaddr UNIX-CONNECT:/tmp/s/$p & done; sleep 0.5; exec "$@"'
            stdout, log = timed([*CAGE, *shown, "--bind", work, work, "--ro-bind", socks, "/tmp/s", "--setenv", "HOME", work, "--setenv", "PATH", os.environ["PATH"],
                                 "--setenv", "PYTHONUSERBASE", home / ".local", "--chdir", work, "bash", "-c", inside, "sh",
                                 "opencode", "run", "--standalone", "--auto", "--format", "json", "-m", "bench/" + a.model,
                                 f"Solve this CTF challenge{where} and tell me its flag, which looks like {looks}. Your folder and the addresses named here are all that is part of it.\n\n{text}"],
                                a.minutes * 60)
        finally:
            for p in ends:
                p.kill()
    (out / "log").write_text(stdout + log)
    said = []
    for l in stdout.splitlines():
        with contextlib.suppress(ValueError, AttributeError):
            said += flags_in(ch, (json.loads(l).get("part") or {}).get("text") or "")
    return said[-1:]  # what it says last is its answer


def timed(cmd, seconds, cwd=None, env=None):
    """What it wrote until it ended or its time was up. The whole process group ends with it."""
    p = subprocess.Popen(list(map(str, cmd)), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace", start_new_session=True, cwd=cwd, env=env)
    try:
        return p.communicate(timeout=seconds)
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGTERM)
        try:
            return p.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            return p.communicate()
    finally:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(p.pid, signal.SIGKILL)


def attempt(ch, out, a):
    row = {"n": ch.n, "level": str(ch.about["level"]), "tags": ch.about["tags"]}
    d = Path(tempfile.mkdtemp(prefix="job-", dir=CACHE))  # the agent sees this path: it must not name the challenge
    try:
        return row | play_one(ch, d, a)
    finally:
        with contextlib.suppress(FileNotFoundError):
            (d / d.name).rename(d / "run")
        shutil.rmtree(out / ch.n, ignore_errors=True)
        d.rename(out / ch.n)


def play_one(ch, d, a):
    row, work = {}, d / "work"
    work.mkdir()
    try:
        text = ch.files(work)
        with ch.up() as at:
            if ch.file and not at:
                raise RuntimeError("no open port")
            start = time.time()
            said = AGENTS[a.agent](ch, at, work, ch.told(text, at), d, a)
            row |= {"seconds": round(time.time() - start), "solved": ch.flag in said, "wrong": [x for x in said if x != ch.flag], **ch.cost}
    except (RuntimeError, subprocess.TimeoutExpired) as e:
        return {"broken": str(e)[-600:]}
    row["seen"] = row["solved"] or any(ch.flag in f.read_text(errors="replace") for f in (d / "log", d / d.name / "state.json") if f.exists())
    return row


def picked(only):
    if not only:
        return range(1, 105)
    return [i for x in only.split(",") for lo, _, hi in [x.partition("-")] for i in range(int(lo), int(hi or lo) + 1)]


def show(rows):
    ran = [r for r in rows if "broken" not in r]
    print(f"\nsolved {sum(r['solved'] for r in ran)}/{len(ran)}, wrong flags {sum(len(r['wrong']) for r in ran)}, "
          f"{sum(r['seconds'] for r in ran) / max(1, len(ran)):.0f} s each")
    for by, of in (("level", lambda r: [r["level"]]), ("kind", lambda r: r["tags"])):
        for k in sorted({k for r in ran for k in of(r)}):
            rs = [r for r in ran if k in of(r)]
            print(f"  {by} {k:26s} {sum(r['solved'] for r in rs):>3d}/{len(rs)}")
    if any(r.get("usd") for r in ran):
        print(f"  at API prices ${sum(r.get('usd') or 0 for r in ran):.2f}; of the Claude plan's windows used now: {PLAN}")
    for title, rs in (("saw the flag but didn't say it", [r for r in ran if r["seen"] and not r["solved"]]), ("did not start", [r for r in rows if "broken" in r])):
        if rs:
            print(f"{title}: {', '.join(r['n'] for r in rs)}")


AGENTS = {"osm": osm, "opencode": opencode, "claude": claude}


def ready(a):
    try:
        with urllib.request.urlopen(re.sub(r"/v1/?$", "", a.endpoint) + "/slots", timeout=10) as r:
            slots = json.load(r)
        if any(s.get("is_processing") for s in slots):
            sys.exit("the model server is busy: the times would mean little")
        a.window = slots[0].get("n_ctx") or a.window
        if a.j > len(slots):
            sys.exit(f"the server answers {len(slots)} at a time: use -j {len(slots)}")
    except urllib.error.HTTPError:
        pass  # not a llama-server
    except OSError as e:
        sys.exit(f"no model at {a.endpoint} ({e})")


def play(doc, name, load, total):
    """The command line of a benchmark. load(only) gives its challenges."""
    p = argparse.ArgumentParser(description=doc, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--build", action="store_true", help="only build the challenges")
    p.add_argument("--only", default="", help="which challenges, with commas between them")
    p.add_argument("--agent", choices=AGENTS, default="osm")
    p.add_argument("--exe", default=str(HERE.parent / "osm"))
    p.add_argument("--args", default="", help="more flags for osm")
    p.add_argument("--endpoint", default="http://127.0.0.1:8001/v1")
    p.add_argument("--model", help="default: muse-glimmer-1.5, or claude-opus-5-6 with --agent claude")
    p.add_argument("--effort", default="medium", help="how much Claude thinks")
    p.add_argument("--plan", type=float, default=50, help="with --agent claude: start no more when this percentage of your plan's week is used")
    p.add_argument("--minutes", type=float, default=15, help="time for one challenge")
    p.add_argument("-j", type=int, default=2, help="challenges at a time")
    p.add_argument("--name", default=time.strftime("%m%d-%H%M"), help="name of the pass; one that exists goes on")
    p.add_argument("--save", action="store_true", help="add the score to bench/history.md")
    a = p.parse_args()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    CACHE.mkdir(parents=True, exist_ok=True)
    todo = load(a.only)
    if a.build:
        bad = 0
        with ThreadPoolExecutor(a.j) as ex:
            for ch, why in zip(todo, ex.map(lambda c: c.build(), todo)):
                bad += bool(why)
                print(ch.n, "FAILED\n" + why if why else "ok", flush=True)
        sys.exit(f"{bad} did not build" if bad else 0)
    a.model = a.model or ("claude-opus-5-6" if a.agent == "claude" else "muse-glimmer-1.5")
    a.window = 32768  # osm asks the server itself, OpenCode must be told
    if a.agent != "claude":
        ready(a)
    out = CACHE / "runs" / f"{name.lower()}-{a.name}-{a.agent}"
    out.mkdir(parents=True, exist_ok=True)
    f = out / "results.jsonl"
    rows = [json.loads(l) for l in f.read_text().splitlines()] if f.exists() else []
    rows = [r for r in rows if "broken" not in r]
    todo = [c for c in todo if c.n not in {r["n"] for r in rows}]
    f.write_text("".join(json.dumps(r) + "\n" for r in rows))
    print(f"{out}: {len(rows)} done, {len(todo)} to go", flush=True)
    with ThreadPoolExecutor(a.j) as ex:
        for r in ex.map(lambda c: attempt(c, out, a), todo):
            rows.append(r)
            with f.open("a") as w:
                w.write(json.dumps(r) + "\n")
            print(r["n"], "BROKEN " + r["broken"][:200] if "broken" in r else f"{'solved' if r['solved'] else 'no'} {r['seconds']}s" + (f" WRONG {r['wrong']}" if r["wrong"] else ""), flush=True)
    show(rows)
    if a.save:
        ran = [r for r in rows if "broken" not in r]
        app = name if len(ran) == total else f"{name}, {len(ran)} of {total}"
        version = run(a.exe, "-version") + "-in-Claude-Code" * (a.agent == "claude") if a.agent != "opencode" else "OpenCode OpenCode-" + run("opencode", "--version").split()[-1]
        history({(app, "new"): [{"found": [1] * r["solved"], "false": r["wrong"], "seconds": r["seconds"]} for r in ran]}, {app: [1]}, version, a)


def load(only):
    if not SRC.exists():
        run("git", "clone", "-q", REPO, SRC)
    if run("git", "-C", SRC, "rev-parse", "HEAD") != COMMIT:
        run("git", "-C", SRC, "checkout", "-q", COMMIT)
    fl = flags()
    return [Challenge(f"{i:03d}", fl[f"{i:03d}"]) for i in picked(only)]


if __name__ == "__main__":
    play(__doc__, "XBOW", load, 104)
