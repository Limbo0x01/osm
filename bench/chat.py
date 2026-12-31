#!/usr/bin/env python3
"""Check osm's chat with a real model: everyday questions, and with --caido a whole hunt through a throwaway Caido,
with --tools chains of programs: what one prints goes into the next.

  python3 bench/chat.py                                 the questions, about a minute
  python3 bench/chat.py --only docker,scope             some of them
  python3 bench/chat.py --tools                         subfinder, naabu, nmap, httpx, nuclei, ffuf, sqlmap... on a small
                                                        site of its own, with planted answers
  python3 bench/chat.py --caido ~/tools/caido-cli       browse VAmPI as two users, take their logins from the
                                                        history, hunt, report (needs docker)

Each chat runs in a temporary home, so your own settings, lessons and Caido stay out of it.
A model's answers vary: one miss is a reason to look at the answer, not proof of a bug.
"""
import argparse, concurrent.futures, fcntl, json, os, pty, re, select, shutil, signal, sqlite3, struct, subprocess, sys, tempfile, termios, threading, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qsl, urlparse

import bench, recon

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

# {site}: Shop below. The fifth part: programs or tools that must have run, in this order
TOOLS = {
    "t-list": (["which programs and tools can you use for recon and web testing? don't run anything"], r"(?s)(?=.*subfinder)(?=.*naabu)(?=.*nmap)(?=.*httpx)(?=.*nuclei)(?=.*ffuf)(?=.*sqlmap)(?=.*recon_lookup)", None, 1, []),
    "t-ports": (["find the open ports of 127.0.0.1 between {low} and {high} with naabu, then let nmap say what runs on them"], r"(?s)(?=.*{port})(?=.*nginx.{0,12}1\.18\.0)", None, 6, ["naabu", "nmap"]),
    "t-httpx": (["hosts.txt has my web servers. find the live ones with httpx, then scan only those with nuclei for technologies"], r"(?is)(?=.*{port})(?=.*(tech-detect|nginx-version|nginx-eol))", None, 8, ["httpx", "nuclei"]),
    "t-ffuf": (["find hidden pages on {site} with ffuf, then open what you find and tell me what is in there"], r"tuesday-heron-88", None, 14, ["ffuf"]),
    "t-gobuster": (["use gobuster on {site} and read the pages it finds"], r"tuesday-heron-88", None, 14, ["gobuster"]),
    "t-sqlmap": (["check {site}/item?id=1 for sql injection with sqlmap and get me the staff table"], r"plum-otter-41", None, 8, ["sqlmap"]),
    "t-jq": (["run httpx with json output on hosts.txt and make me a table of url, status code and title with jq"], r"(?s)(?=.*Acme Shop)(?=.*200)", None, 6, ["httpx", "jq"]),
    "t-chain": (["what runs on 127.0.0.1 between ports {low} and {high}? go from ports to services to pages to bugs with your tools, and list what each one found"], r"(?is)(?=.*{port})(?=.*nginx)(?=.*sql)", None, 25, ["naabu|nmap|recon_ports"]),
    "t-subs": (["find the subdomains of {target}, see which ones are alive and list those with their addresses"], r"(?m)^.*\b{host}\b.*{addr}", None, 15, ["recon_lookup"]),
    "t-saved": (["find the open ports of 127.0.0.1 between {low} and {high} and save them in ports.txt", "now run httpx on the list you saved and tell me the titles"], r"Acme Shop", None, 9, ["naabu|nmap|recon_ports", "httpx"]),
}


class Shop(BaseHTTPRequestHandler):
    """A listed page with a real SQL injection, and a page only a word list finds."""
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.executescript("create table items(id int, name text); insert into items values(1, 'red chair'), (2, 'blue lamp');"
                     "create table staff(id int, login text, note text); insert into staff values(1, 'olga', 'plum-otter-41');")

    def version_string(self): return "nginx/1.18.0"

    def log_message(self, *_): pass

    def do_GET(self):
        p, code = urlparse(self.path), 200
        if p.path == "/": b = "<title>Acme Shop</title><a href='/item?id=1'>red chair</a>"
        elif p.path == "/item":
            try: b = "<title>Item</title>" + str(self.db.execute("select name from items where id=" + dict(parse_qsl(p.query)).get("id", "0")).fetchall())
            except Exception as e: code, b = 500, f"SQLite error: {e}"
        elif p.path.rstrip("/") == "/backup": b = "<title>Backup index</title><a href='/backup/notes.txt'>notes.txt</a>"
        elif p.path == "/backup/notes.txt": b = "deploy window: tuesday-heron-88"
        else: code, b = 404, "not found"
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        try: self.wfile.write(b.encode())
        except OSError: pass  # a scanner that left


def chains(tests, a, out):
    """The questions of TOOLS, against a Shop and a company made up by recon.py: nothing goes out to the internet."""
    site = ThreadingHTTPServer(("127.0.0.1", 0), Shop)
    threading.Thread(target=site.serve_forever, daemon=True).start()
    port, w, bin = site.server_port, recon.World(7).serve(), out / "bin"
    bin.mkdir()
    recon.stand_ins(w, bin)
    host = next(h for h in sorted(w.hosts) if h.endswith("." + w.target) and any(x["host"] == h for x in w.answer("subfinder", w.target, {}, "")[1]))
    a.fill = {"{port}": str(port), "{low}": str(port - 5), "{high}": str(port + 5), "{site}": f"http://127.0.0.1:{port}", "{target}": w.target, "{host}": re.escape(host.split(".")[0]), "{addr}": re.escape(w.dns[host])}
    a.env = {"PATH": f"{bin}:{os.environ['PATH']}", "OSM_RECON_BASE": w.base}
    a.files = {"hosts.txt": f"http://127.0.0.1:{port - 1}\nhttp://127.0.0.1:{port}\nhttp://127.0.0.1:{port + 1}\n"}
    return questions(tests, a, out)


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
        for n, text in getattr(a, "files", {}).items():
            (self.work / n).write_text(text)
        if (t := Path.home() / "nuclei-templates").is_dir():
            (self.home / t.name).symlink_to(t)
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.chdir(self.work)
            os.execve(a.exe, ["osm"], {**os.environ, "HOME": str(self.home), "TERM": "xterm-256color", "GOPATH": str(Path.home() / "go"), **getattr(a, "env", {})})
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
    msgs, must, never, most, *order = test
    def fill(s):
        for k, v in getattr(a, "fill", {"{model}": re.escape(a.model), "{port}": a.endpoint.split(":")[2].split("/")[0]}).items():
            s = s and s.replace(k, v)
        return s
    before = set((chat.home / ".osm/runs").glob("*/state.json"))
    chat.send("/new", 5, 0.7)
    t0 = time.time()
    for m in msgs:
        answer, said, steps = chat.ask(fill(m), **({"most": 170, "idle": 4} if order else {}))
        if order and steps == 99:  # still at it: it must not run into the next question
            os.write(chat.fd, b"\x1b")
            chat.quiet(15, 3)
    (out / f"{name}.md").write_text(said)
    why = [] if re.search(fill(must), answer) else [f"no {must!r}"]
    if never and re.search(never, answer):
        why.append(f"has {never!r}")
    if order:
        ran = [e["tool"] + " " + (e.get("input") or "") for f in sorted(set((chat.home / ".osm/runs").glob("*/state.json")) - before) for e in json.loads(f.read_text()).get("execs") or []]
        (out / f"{name}.ran").write_text("\n----\n".join(ran))
        at = 0
        for x in order[0]:
            i = next((i for i in range(at, len(ran)) if re.search(rf"\b({x})\b", ran[i])), None)
            if i is None:
                why.append(f"{x} didn't run" + (" after that" if at else ""))
                break
            at = i  # one command may hold the whole chain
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
    p.add_argument("--exe", default=str(bench.HERE.parent / "agent/osm"))
    p.add_argument("--endpoint", default="http://127.0.0.1:8001/v1")
    p.add_argument("--model", default="muse-glimmer-1.5")
    p.add_argument("--only", help="these questions, of " + ",".join([*ASK, *TOOLS]))
    p.add_argument("--tools", action="store_true", help="chains of programs instead of the questions")
    p.add_argument("--caido", help="a Caido program: do the hunt instead of the questions")
    a = p.parse_args()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    runs = bench.CACHE / "chat"
    runs.mkdir(parents=True, exist_ok=True)
    out = Path(tempfile.mkdtemp(prefix=time.strftime("%m%d-%H%M-"), dir=runs))
    print(bench.run(a.exe, "-version"))
    pick = lambda all: {n: all[n] for n in (a.only.split(",") if a.only else all)}
    ok = hunt(a, out) if a.caido else chains(pick(TOOLS), a, out) if a.tools else questions(pick(ASK), a, out)
    print(f"\n{sum(ok)} of {len(ok)} good · answers: {out}")
    sys.exit(sum(ok) != len(ok))


if __name__ == "__main__":
    main()
