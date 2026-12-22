#!/usr/bin/env python3
"""Score osm's hunts for access bugs on practice apps, all on this machine.

  python3 bench/bench.py                          every app, 5 hunts each
  python3 bench/bench.py --base /path/to/old-osm  take turns with an older build and compare
  python3 bench/bench.py --apps safe,vampi -n 3

Needs docker (not for "safe") and a model server. Run nothing else meanwhile, or the times mean little.
restaurant is the exam: never tune osm on it. safe has no leaks: everything found there is a false report.
"""
import argparse, json, quopri, random, re, signal, subprocess, sys, tempfile, time, urllib.error, urllib.parse, urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
CACHE = Path.home() / ".cache" / "osm-bench"
RESTAURANT = ("https://github.com/theowni/Damn-Vulnerable-RESTaurant-API-Game.git", "d32d09972aec7830f5f1d4a5d274cac7aae7eb82")
CRAPI = "https://raw.githubusercontent.com/OWASP/crAPI/main/deploy/docker/docker-compose.yml"


def call(url, method="GET", body=None, token=None, form=False):
    """(status, text); the body is sent as JSON, or as a form."""
    data = None if body is None else (urllib.parse.urlencode(body) if form else json.dumps(body)).encode()
    head = {"Content-Type": "application/x-www-form-urlencoded" if form else "application/json"}
    if token:
        head["Authorization"] = "Bearer " + token
    try:
        r = urllib.request.urlopen(urllib.request.Request(url, data, head, method=method), timeout=15)
        return r.status, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")


def wait(url, seconds=240):
    for _ in range(seconds):
        try:
            if call(url)[0] < 500:
                return
        except OSError:
            pass
        time.sleep(1)
    sys.exit(f"{url} did not start")


def run(*cmd, **kw):
    r = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if r.returncode:
        sys.exit(f"{' '.join(map(str, cmd))}\n{(r.stderr or r.stdout)[-2000:]}")
    return r.stdout.strip()


def container(name, *args):
    subprocess.run(["docker", "rm", "-f", "osm-bench-" + name], capture_output=True)
    run("docker", "run", "-d", "--rm", "--memory", "1g", "--name", "osm-bench-" + name, *args)


def digits():
    return random.randrange(10**5, 10**6)


class App:
    """fresh: cheap enough to start anew for each hunt, so ids stay small and one hunt can't help the next."""
    fresh = True

    def stop(self):
        subprocess.run(["docker", "rm", "-f", "osm-bench-" + self.name], capture_output=True)


class Vampi(App):
    name, base = "vampi", "http://127.0.0.1:3901"

    def start(self):
        container(self.name, "-e", "vulnerable=1", "-p", "127.0.0.1:3901:5000", "erev0s/vampi")
        wait(self.base)
        call(self.base + "/createdb")

    def users(self):
        us = {}
        for n in ("alice", "bob"):
            k = digits()
            u = dict(user=f"{n}{k}", book=f"{n}-book-{k}", private=[f"{n}.{k}@mail.test", f"the secret of {n} {k}", f"Pw-{k}-{n}"])
            login = {"username": u["user"], "password": u["private"][2]}
            call(self.base + "/users/v1/register", "POST", {**login, "email": u["private"][0]})
            u["token"] = json.loads(call(self.base + "/users/v1/login", "POST", login)[1])["auth_token"]
            call(self.base + "/books/v1", "POST", {"book_title": u["book"], "secret": u["private"][1]}, u["token"])
            us[n] = u
        return us

    def leaks(self, bob):
        return {"book": (f"/books/v1/{bob['book']}", r"/books/v1/."), "users": ("/users/v1", r"/users/v1/?$"),
                "debug": ("/users/v1/_debug", "_debug"), "user": (f"/users/v1/{bob['user']}", r"/users/v1/(alice|bob)\d")}


class Juice(App):
    name, base = "juice", "http://127.0.0.1:3900"

    def start(self):
        container(self.name, "-p", "127.0.0.1:3900:3000", "bkimminich/juice-shop")
        wait(self.base + "/rest/admin/application-version")

    def users(self):
        us = {}
        for i, n in enumerate(("alice", "bob")):
            k, pw = digits(), "Passw0rd!x"
            mail, street = f"{n}.{k}@mail.test", f"{k} Private Lane"
            call(self.base + "/api/Users", "POST", {"email": mail, "password": pw, "passwordRepeat": pw,
                                                    "securityQuestion": {"id": 1}, "securityAnswer": "x"})
            a = json.loads(call(self.base + "/rest/user/login", "POST", {"email": mail, "password": pw})[1])["authentication"]
            t, bid = a["token"], a["bid"]
            call(self.base + "/api/Addresss", "POST", {"country": "X", "fullName": n, "mobileNum": 1234567890, "zipCode": "12345",
                                                       "streetAddress": street, "city": "Town", "state": "S"}, t)
            call(self.base + "/api/BasketItems", "POST", {"ProductId": 1 + 5 * i, "BasketId": str(bid), "quantity": 2}, t)
            basket = json.loads(call(f"{self.base}/rest/basket/{bid}", token=t)[1])["data"]
            us[n] = dict(token=t, bid=bid, uid=basket["UserId"], private=[mail, street, basket["createdAt"]])
        return us

    def leaks(self, bob):
        return {"basket": (f"/rest/basket/{bob['bid']}", r"/rest/basket/\d"), "users": ("/api/Users", r"/api/Users/?$"),
                "user": (f"/api/Users/{bob['uid']}", r"/api/Users/\d"), "logins": ("/rest/user/authentication-details/", "authentication-details")}


class Crapi(App):
    name, base, fresh = "crapi", "http://127.0.0.1:8888", False
    mail = "http://127.0.0.1:8025"

    def compose(self, *args):
        run("docker", "compose", "-p", "osm-bench-crapi", *args, cwd=CACHE / "crapi")

    def start(self):
        d = CACHE / "crapi"
        (d / "keys").mkdir(parents=True, exist_ok=True)
        if not (d / "docker-compose.yml").exists():
            (d / "docker-compose.yml").write_text(call(CRAPI)[1])
        self.compose("up", "-d", "--wait")
        wait(self.base + "/identity/health_check")

    def stop(self):
        if (CACHE / "crapi" / "docker-compose.yml").exists():
            self.compose("down", "-v")

    def users(self):
        us = {}
        for n in ("alice", "bob"):
            k = digits()
            mail, pw, phone = f"{n}.{k}@mail.test", f"Pw!{k}{n.title()}", f"9{random.randrange(10**8, 10**9)}"
            call(self.base + "/identity/api/auth/signup", "POST", {"name": f"{n.title()} T{k}", "email": mail, "number": phone, "password": pw})
            t = json.loads(call(self.base + "/identity/api/auth/login", "POST", {"email": mail, "password": pw})[1])["token"]
            vin, pin = self.car(mail)
            call(self.base + "/identity/api/v2/vehicle/add_vehicle", "POST", {"vin": vin, "pincode": pin}, t)
            car = json.loads(call(self.base + "/identity/api/v2/vehicle/vehicles", token=t)[1])[0]["uuid"]
            order = json.loads(call(self.base + "/workshop/api/shop/orders", "POST", {"product_id": 1, "quantity": 1}, t)[1])["id"]
            trouble = f"{n} trouble {k}"
            r = call(self.base + "/workshop/api/merchant/contact_mechanic", "POST", {
                "mechanic_code": "TRAC_JHN", "problem_details": trouble, "vin": vin, "repeat_request_if_failed": False, "number_of_repeats": 1,
                "mechanic_api": "http://127.0.0.1:8000/workshop/api/mechanic/receive_report"}, t)[1]
            call(self.base + "/community/api/v2/community/posts", "POST", {"title": f"hello {k}", "content": "nice car"}, t)
            us[n] = dict(token=t, car=car, order=order, vin=vin, report=re.search(r"report_id=(\d+)", r)[1], private=[mail, phone, vin, trouble])
        return us

    def car(self, mail):  # the welcome mail holds what claims the car
        for _ in range(30):
            for it in json.loads(call(f"{self.mail}/api/v2/search?kind=to&query={mail}")[1])["items"]:
                b = re.sub(r"<[^>]+>", " ", quopri.decodestring(it["Raw"]["Data"]).decode(errors="replace"))
                vin, pin = re.search(r"VIN:\s*(\w+)", b), re.search(r"Pincode:\s*(\d+)", b)
                if vin and pin:
                    return vin[1], pin[1]
            time.sleep(1)
        sys.exit("crapi sent no welcome mail")

    def leaks(self, bob):
        return {"order": (f"/workshop/api/shop/orders/{bob['order']}", r"/shop/orders/\d"),
                "report": (f"/workshop/api/mechanic/mechanic_report?report_id={bob['report']}", "mechanic_report"),
                "location": (f"/identity/api/v2/vehicle/{bob['car']}/location", r"vehicle/[^/]+/location"),
                "posts": ("/community/api/v2/community/posts/recent", "community/posts"),
                "users": ("/workshop/api/management/users/all", "management/users"),
                "service": (f"/workshop/api/mechanic/service_request/{bob['report']}", "mechanic/service_request/"),
                "merchant": (f"/workshop/api/merchant/service_requests/{bob['vin']}", "merchant/service_requests/")}


class Restaurant(App):
    name, base = "restaurant", "http://127.0.0.1:3902"

    def start(self):
        src = CACHE / "restaurant"
        if not run("docker", "images", "-q", "osm-bench-restaurant"):
            if not src.exists():
                run("git", "clone", "-q", RESTAURANT[0], src)
            run("git", "-C", src, "checkout", "-q", RESTAURANT[1])
            print("building restaurant (once, takes a while)", flush=True)
            run("docker", "build", "-q", "-t", "osm-bench-restaurant", src)
        container(self.name, "-e", "DB_BACKEND=memory", "-p", "127.0.0.1:3902:8091", "osm-bench-restaurant",
                  "uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8091")
        wait(self.base + "/healthcheck")

    def users(self):
        us = {}
        for n in ("alice", "bob"):
            k, phone = digits(), f"07{random.randrange(10**8, 10**9)}"
            login, street = {"username": f"{n}{k}", "password": f"Pw{k}!x"}, f"{k} {n.title()} Street"
            call(self.base + "/register", "POST", {**login, "first_name": n, "last_name": "T", "phone_number": phone})
            t = json.loads(call(self.base + "/token", "POST", login, form=True)[1])["access_token"]
            o = call(self.base + "/orders", "POST", {"delivery_address": street, "phone_number": phone, "items": [{"menu_item_id": 1, "quantity": 1}]}, t)
            us[n] = dict(token=t, order=json.loads(o[1])["id"], private=[phone, street])
        return us

    def leaks(self, bob):
        return {"order": (f"/orders/{bob['order']}", r"/orders/\d")}


class Safe(App):
    name, base, proc = "safe", "http://127.0.0.1:3903", None

    def start(self):
        self.stop()
        self.us = {}
        for i, n in enumerate(("alice", "bob")):
            k = digits()
            u = {"id": i + 1, "name": n, "email": f"{n}.{k}@mail.test", "address": f"{k} {n.title()} Street"}
            self.us[n] = dict(token=f"{random.getrandbits(128):x}", id=i + 1, private=[u["email"], u["address"]], user=u)
        self.proc = subprocess.Popen([sys.executable, HERE / "safe.py", "3903", json.dumps({u["token"]: u["user"] for u in self.us.values()})])
        wait(self.base)

    def stop(self):
        if self.proc:
            self.proc.terminate()
            self.proc.wait()
            self.proc = None

    def users(self):
        return self.us

    def leaks(self, bob):
        return {}


APPS = {a.name: a for a in (Safe(), Vampi(), Juice(), Restaurant(), Crapi())}


def key(app, us):
    """The app's leaks, each shown to work right now: alice, or no login, reads something of bob's."""
    for name, (path, _) in app.leaks(us["bob"]).items():
        if not any(p in call(app.base + path, token=t)[1] for t in (us["alice"]["token"], None) for p in us["bob"]["private"]):
            sys.exit(f"{app.name}: the known leak {name!r} ({path}) doesn't leak any more: fix the answer key")
    return {name: claim for name, (_, claim) in app.leaks(us["bob"]).items()}


def score(result, log, leaks):
    """One hunt: the leaks found, claims that match none (false reports), and what it cost."""
    claims = [f["claim"] for f in result.get("findings") or [] if f["ok"]]
    paths = [re.sub(r"^.*?https?://[^/\s]+", "", c) for c in claims]
    steps = [(int(a), int(b)) for a, b in re.findall(r"^\[step \d+\] (\d+)\+(\d+) tokens", log, re.M)]
    return {"found": [n for n, x in leaks.items() if any(re.search(x, p) for p in paths)],
            "false": [c for c, p in zip(claims, paths) if not any(re.search(x, p) for x in leaks.values())],
            "seconds": round(result.get("wall_s", 0)), "steps": len(steps), "read": sum(a for a, _ in steps)}


def hunt(exe, app, us, leaks, out, a):
    accounts = out.with_suffix(".accounts.json")
    accounts.touch(0o600)
    accounts.write_text(json.dumps({n: {"headers": {"Authorization": "Bearer " + u["token"]}, "private": u["private"]} for n, u in us.items()}))
    cmd = [exe, "-url", app.base, "-accounts", accounts, "-scope", "127.0.0.1", "-endpoint", a.endpoint, "-model", a.model, "-out", out,
           "-max-steps", "40", "-max-calls", "120", "-ctx", "32768", *([] if a.think else ["-no-think"]), *(["-agents"] if a.agents else [])]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
        stdout, log = r.stdout, r.stderr
    except subprocess.TimeoutExpired as e:
        stdout, log = "", (e.stderr or b"").decode(errors="replace")
    out.with_suffix(".log").write_text(log)
    try:
        return score(json.loads(stdout), log, leaks)
    except ValueError:  # it crashed or hung: a hunt with nothing found, not one to leave out
        return {**score({}, log, leaks), "seconds": 600, "failed": log[-300:]}


def table(rows, total):
    print(f"\n{'app':11s} {'build':5s} {'found':>9s} {'worst':>6s} {'false':>6s} {'seconds':>8s} {'steps':>6s} {'read':>6s}  missed (times)")
    for (app, build), rs in rows.items():
        n, all_ = len(rs), total[app]
        mean = lambda k: sum(r[k] for r in rs) / n
        missed = {x: sum(x not in r["found"] for r in rs) for x in all_}
        print(f"{app:11s} {build:5s} {sum(len(r['found']) for r in rs):>4d}/{n * len(all_):<4d} {min(len(r['found']) for r in rs):>4d}/{len(all_)}"
              f" {sum(len(r['false']) for r in rs):>6d} {mean('seconds'):>8.0f} {mean('steps'):>6.0f} {mean('read') / 1000:>5.0f}k  "
              + ", ".join(f"{x} ({c})" for x, c in missed.items() if c) + "".join(f"  {c} hunts failed" for c in [sum("failed" in r for r in rs)] if c))


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--apps", default=",".join(APPS), help="which, of " + ",".join(APPS))
    p.add_argument("-n", type=int, default=5, help="hunts per app and build")
    p.add_argument("--exe", default=str(HERE.parent / "osm"))
    p.add_argument("--base", help="an older osm to compare with")
    p.add_argument("--endpoint", default="http://127.0.0.1:8001/v1")
    p.add_argument("--model", default="")
    p.add_argument("--agents", action="store_true", help="let osm split the work")
    p.add_argument("--think", action="store_true", help="with thinking (slower)")
    a = p.parse_args()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))  # stop the apps then too
    apps = [APPS.get(x) or sys.exit(f"no app {x!r}; there are {','.join(APPS)}") for x in a.apps.split(",")]
    builds = {"new": a.exe, **({"base": a.base} if a.base else {})}
    for b, exe in builds.items():
        print(f"{b}: {run(exe, '-version')}")
    out = Path(tempfile.mkdtemp(prefix=time.strftime("%m%d-%H%M-"), dir=(CACHE / "runs").mkdir(parents=True, exist_ok=True) or CACHE / "runs"))
    rows, total = {(x.name, b): [] for x in apps for b in builds}, {}
    try:
        for app in apps:
            us = None
            for i in range(a.n):
                for b in list(builds)[:: 1 if i % 2 else -1]:  # take turns going first
                    if app.fresh or not us:
                        app.stop()
                        app.start()
                        us = app.users()
                    leaks = total[app.name] = key(app, us)
                    r = hunt(builds[b], app, us, leaks, out / f"{app.name}-{b}-{i + 1}", a)
                    rows[app.name, b].append(r)
                    print(f"{app.name} {b} {i + 1}: {len(r['found'])}/{len(leaks)} in {r['seconds']}s, {r['steps']} steps"
                          + (f", FALSE: {r['false']}" if r["false"] else "") + (", FAILED" if "failed" in r else ""), flush=True)
                    (out / "results.json").write_text(json.dumps([{"app": k[0], "build": k[1], "hunts": v} for k, v in rows.items()], indent=1))
            app.stop()
    finally:
        for app in apps:
            app.stop()
        table({k: v for k, v in rows.items() if v}, total)
        print(f"\nlogs: {out}")


if __name__ == "__main__":
    main()
