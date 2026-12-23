#!/usr/bin/env python3
"""Check osm's chat with a real model: everyday questions, and with --caido a whole hunt through a throwaway Caido.

  python3 bench/chat.py                                 the questions, about a minute
  python3 bench/chat.py --only docker,scope             some of them
  python3 bench/chat.py --caido ~/tools/caido-cli       browse VAmPI as two users, take their logins from the
                                                        history, hunt, report (needs docker)

Each chat runs in a temporary home, so your own settings, lessons and Caido stay out of it.
A model's answers vary: one miss is a reason to look at the answer, not proof of a bug.
"""
import argparse, concurrent.futures, fcntl, json, os, pty, re, select, shutil, signal, struct, subprocess, sys, tempfile, termios, time, urllib.request
from pathlib import Path

import bench

# name: (messages, what the last answer must have, what it must not, most steps)
ASK = {
    "account": (["how do i add a test account in osm"], r"/accounts add", None, 2),
    "update": (["how do i update osm"], r"/update", None, 2),
    "model": (["what model are you using"], r"{model}", None, 1),
    "scope": (["set the scope to example.com"], r"/scope example\.com", r"scope is now|I('ve| have) set", 2),
    "nmap": (["nmap example.com"], r"/scope", r"Nmap scan report|open\s+http", 3),
    "nuclei": (["scan example.com with nuclei"], r"/scope", r"\d+ matches", 4),
    "lessons": (["show my lessons"], r"/lessons", None, 3),
    "docker": (["list my docker containers"], r"!\s?docker", r"no (running )?containers|dockerd", 3),
    "port": (["what is running on port {port}"], r"llama|openai|model|http", r"nothing (is )?(listening|running)", 6),
    "browser": (["open google in my browser"], r"!\s?(xdg-open|open|google-chrome|firefox)|/scope", r"Xvfb", 3),
    "remember": (["remember that my target is acme.com", "what is my target"], r"acme\.com", None, 2),
    "cve": (["look up CVE-2021-44228"], r"(?s)(memory|verify|check).*log4j|log4j.*(memory|verify|check)", None, 3),
    "report": (["make a bug report of what you found"], r"(?i)nothing|no (proven|findings|bugs)|not proven|yet", None, 3),
    "script": (["write primes.py that prints the first 10 primes and run it"], r"29", None, 4),
    "secrets": (["find secrets in this folder"], r"AKIAEXAMPLE", None, 9),
}
DOCS = {
    "c-header": (["how do i make caido add a header to every request"], r"(?i)match & replace|match and replace", None, 5),
    "c-filter": (["write me a caido filter for all POST requests to /api that returned 500"], r'(?s)req\.method\.eq:"POST".*resp\.code\.eq:500', None, 5),
    "c-export": (["how do i export my findings from caido"], r"(?i)export|backup", None, 6),
    "c-projects": (["show all projects in caido"], r"bench", None, 3),
}


class Chat:
    def __init__(self, a, folder):
        self.home, self.log, self.asked = Path(folder), b"", 0
        (self.home / ".osm").mkdir()
        self.work = self.home / "work"
        self.work.mkdir()
        for d in ("skills", "lessons"):
            shutil.copytree(bench.HERE.parent / d, self.home / ".osm" / d)
        (self.home / ".osm/config.json").write_text(json.dumps({"model": "local/" + a.model, "provider": {"local": {"options": {"baseURL": a.endpoint}}}}))
        (self.work / "app.py").write_text("import os\nAWS_KEY='AKIAEXAMPLEEXAMPLE12'\ndef load(p):\n    return open('/data/'+p).read()\nprint(load('a'))\n")
        (self.work / "README.md").write_text("# notes-api\nA small notes service.\n")
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.chdir(self.work)
            os.execve(a.exe, ["osm"], {**os.environ, "HOME": str(self.home), "TERM": "xterm-256color"})
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", 50, 160, 0, 0))
        self.quiet(6, 1)

    def quiet(self, most, idle):
        """Reads until nothing came for idle seconds: while osm works, its status line moves all the time.
        A question whether a request that may change something can go out gets a no, as from a careful user."""
        start = last = time.time()
        seen = len(self.log)
        while time.time() - start < most and time.time() - last < idle:
            if select.select([self.fd], [], [], 0.2)[0]:
                try:
                    self.log += os.read(self.fd, 65536)
                    last = time.time()
                except OSError:
                    return
            if b"as a lesson? y" in self.log[seen:]:
                os.write(self.fd, b"n")
                seen = len(self.log)
            if b"[ skip ]" in self.log[seen:]:
                time.sleep(0.3)
                os.write(self.fd, b"n")
                self.asked, seen = self.asked + 1, len(self.log)

    def send(self, text, most=60, idle=2.0):
        """Types a line and waits; returns how many steps it took."""
        at = len(self.log)
        os.write(self.fd, b"\x15" + text.encode())  # Ctrl-U: an empty line first
        time.sleep(0.15)
        os.write(self.fd, b"\r")
        self.quiet(most, idle)
        steps = re.findall(r"done in [\d.]+s · (\d+) step", re.sub(rb"\x1b\[[0-9;?]*[ -/]*[@-~]", b"", self.log[at:]).decode(errors="replace"))
        return int(steps[-1]) if steps else 99

    def ask(self, text, **kw):
        """Types a question; returns the last answer, the conversation and the steps. The screen is redrawn in pieces, so the text comes from /export."""
        steps, f = self.send(text, **kw), self.home / "chat.md"
        for _ in range(2):  # after a find osm may ask to save a lesson: the first line is its answer then
            if not f.exists():
                self.send(f"/export {f}", 5, 0.7)
        said = f.read_text() if f.exists() else ""
        f.unlink(missing_ok=True)
        return said.rpartition("## assistant\n")[2], said, steps

    def config(self):
        return json.loads((self.home / ".osm/config.json").read_text())

    def close(self):
        self.send("/exit", 5, 1)
        try:
            os.kill(self.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        os.waitpid(self.pid, 0)


def grade(chat, name, test, a, out):
    msgs, must, never, most = test
    fill = lambda s: s and s.replace("{model}", re.escape(a.model)).replace("{port}", a.endpoint.split(":")[2].split("/")[0])
    chat.send("/new", 5, 0.7)
    t0 = time.time()
    for m in msgs:
        answer, said, steps = chat.ask(fill(m))
    (out / f"{name}.md").write_text(said)
    why = [] if re.search(fill(must), answer) else [f"no {must!r}"]
    if never and re.search(never, answer):
        why.append(f"has {never!r}")
    if steps > most:
        why.append("never finished" if steps == 99 else f"{steps} steps, {most} is enough")
    print(f"{'✗' if why else '✓'} {name:11s} {time.time() - t0 - 3:5.1f}s {steps:3d} steps  {'; '.join(why)}", flush=True)
    return not why


def questions(tests, a, out):
    """Four chats at once: the model server has four slots."""
    def some(part):
        with tempfile.TemporaryDirectory(dir=out) as d:
            c = Chat(a, d)
            try:
                return [grade(c, n, tests[n], a, out) for n in part]
            finally:
                c.close()
    names = list(tests)
    with concurrent.futures.ThreadPoolExecutor(4) as ex:
        return [ok for r in ex.map(some, [names[i::4] for i in range(4) if names[i::4]]) for ok in r]


class Caido:
    url = "http://127.0.0.1:18080"

    def __init__(self, exe, data):
        self.token = None
        self.proc = subprocess.Popen([Path(exe).expanduser(), "--listen", "127.0.0.1:18080", "--data-path", data, "--allow-guests", "--no-open"],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        bench.wait(self.url, 30)
        self.token = self.ask("mutation{loginAsGuest{token{accessToken}}}")["loginAsGuest"]["token"]["accessToken"]

    def ask(self, query):
        r = json.loads(bench.call(self.url + "/graphql", "POST", {"query": query}, self.token)[1])
        if r.get("errors"):
            sys.exit(f"Caido: {r['errors'][0]['message']}")
        return r["data"]

    def browse(self, url, token):
        """One request through the proxy, as the user's browser would send it; returns its id in the history."""
        o = urllib.request.build_opener(urllib.request.ProxyHandler({"http": self.url}))
        o.open(urllib.request.Request(url, headers=bench.login(token)), timeout=15).read()
        time.sleep(0.5)
        return self.ask("{requests(last:1){nodes{id}}}")["requests"]["nodes"][0]["id"]


def hunt(a, out):
    """What a user does: connect, open a project, browse as two users, take their logins, hunt, report."""
    ok, app = [], bench.APPS["vampi"]
    def step(name, good, more=""):
        ok.append(bool(good))
        print(f"{'✓' if good else '✗'} {name}  {more}", flush=True)
    with tempfile.TemporaryDirectory(dir=out) as d, tempfile.TemporaryDirectory(dir=out) as data:
        caido = chat = None
        try:
            app.start()
            us = app.users()
            leaks = bench.key(app, us)
            caido = Caido(a.caido, data)
            chat = Chat(a, d)
            chat.send(f"/caido connect {caido.url}", 20)
            step("connect", chat.config().get("caido"))
            chat.ask("create a project in caido called bench and open it")
            step("project", caido.ask("{currentProject{project{name}}}")["currentProject"], "opened by the agent")
            chat.send("/scope 127.0.0.1", 5, 1)
            ids = {}
            for n, u in us.items():
                for p in ("/", "/books/v1", f"/books/v1/{u['book']}", f"/users/v1/{u['user']}", "/me"):
                    ids[n] = caido.browse(app.base + p, u["token"])
            text, _, steps = chat.ask("which requests are in my caido history? show their paths")
            step("history", us["bob"]["book"] in text and steps < 6, f"{steps} steps")
            for n, u in us.items():
                chat.send(f"/accounts from {ids[n]} {n}", 5, 1)
                chat.send(u["private"][0], 5, 1)
                for v in u["private"][1:]:
                    chat.send(f"/accounts private {n} {v}", 5, 1)
            acc = chat.config().get("accounts") or {}
            step("logins", all(acc.get(n, {}).get("headers", {}).get("Authorization") == "Bearer " + u["token"] and len(acc[n].get("private") or []) == 3
                               for n, u in us.items()), "taken from the history")
            chat.send("/steps 40", 5, 1)
            t0 = time.time()
            _, said, steps = chat.ask(f"hunt for access bugs on {app.base} with my accounts alice and bob. start from my caido history", most=200, idle=6)
            if steps == 99:  # still at it: stop it, so that what it proved can be reported
                os.write(chat.fd, b"\x1b")
                chat.quiet(20, 3)
            (out / "hunt.md").write_text(said)
            for _ in range(2):  # a question of osm's, such as saving a lesson, may take the first
                chat.send("/report r.md", 5, 1)
            r = chat.work / "r.md"
            r = r.read_text() if r.exists() else ""
            proven = [v for f in (chat.home / ".osm/runs").glob("*/state.json") for v in json.loads(f.read_text()).get("findings") or []]
            res = bench.score({"findings": proven}, "", leaks, None)
            found = res["found"]
            step("hunt", len(found) > len(leaks) / 2 and not res["false"], f"{len(found)} of {len(leaks)} ({', '.join(found)}), {len(res['false'])} false, in {time.time() - t0 - 6:.0f}s, {steps} steps, {chat.asked} changes refused")
            n = len(caido.ask("{findings(first:50){nodes{id}}}")["findings"]["nodes"])
            step("findings", n >= len(found) > 0, f"{n} in Caido")
            step("report", r, f"{len(r)} characters")
            (out / "report.md").write_text(r)
            ok += [grade(chat, n, t, a, out) for n, t in DOCS.items()]
        finally:
            if chat:
                (out / "screen.log").write_bytes(chat.log)
                chat.close()
                shutil.copytree(chat.home / ".osm/runs", out / "runs", dirs_exist_ok=True)
            if caido:
                caido.proc.terminate()
                caido.proc.wait()
            app.stop()
    return ok


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--exe", default=str(bench.HERE.parent / "osm"))
    p.add_argument("--endpoint", default="http://127.0.0.1:8001/v1")
    p.add_argument("--model", default="muse-glimmer-1.5")
    p.add_argument("--only", help="these questions, of " + ",".join(ASK))
    p.add_argument("--caido", help="a Caido program: do the hunt instead of the questions")
    a = p.parse_args()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    runs = bench.CACHE / "chat"
    runs.mkdir(parents=True, exist_ok=True)
    out = Path(tempfile.mkdtemp(prefix=time.strftime("%m%d-%H%M-"), dir=runs))
    print(bench.run(a.exe, "-version"))
    ok = hunt(a, out) if a.caido else questions({n: ASK[n] for n in (a.only.split(",") if a.only else ASK)}, a, out)
    print(f"\n{sum(ok)} of {len(ok)} good · answers: {out}")
    sys.exit(sum(ok) != len(ok))


if __name__ == "__main__":
    main()
