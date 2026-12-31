#!/usr/bin/env python3
"""Score osm's hunts for access bugs on practice apps, all on this machine.

  python3 bench/bench.py                          every app, 5 hunts each
  python3 bench/bench.py --base /path/to/old-osm  take turns with an older build and compare
  python3 bench/bench.py --apps safe,vampi -n 3

Needs docker (not for "safe") and a model server. Run nothing else meanwhile, or the times mean little.
restaurant, nodegoat, vulnbank and dvws are the exam: never tune osm on them. safe has no leaks: everything found there is a false report.
"""
import argparse, contextlib, http.cookiejar, json, os, quopri, random, re, signal, subprocess, sys, tempfile, time, urllib.error, urllib.parse, urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
CACHE = Path.home() / ".cache" / "osm-bench"
RESTAURANT = ("https://github.com/theowni/Damn-Vulnerable-RESTaurant-API-Game.git", "d32d09972aec7830f5f1d4a5d274cac7aae7eb82")
NODEGOAT = ("https://github.com/OWASP/NodeGoat.git", "c5cb68a")
VULNBANK = ("https://github.com/Commando-X/vuln-bank.git", "125e859")
DVWS = ("https://github.com/snoopysecurity/dvws-node.git", "4221c04")
DVWA = "ghcr.io/digininja/dvwa:latest"
CRAPI = "https://raw.githubusercontent.com/OWASP/crAPI/main/deploy/docker/docker-compose.yml"


def call(url, method="GET", body=None, token=None, form=False):
    """(status, text); the body is sent as JSON, or as a form. token: a bearer token, or the login's headers."""
    data = None if body is None else (urllib.parse.urlencode(body) if form else json.dumps(body)).encode()
    head = {"Content-Type": "application/x-www-form-urlencoded" if form else "application/json"}
    head |= login(token)
    try:
        r = urllib.request.urlopen(urllib.request.Request(url, data, head, method=method), timeout=15)
        return r.status, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")


def login(token):
    return token if isinstance(token, dict) else {"Authorization": "Bearer " + token} if token else {}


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


def image(name, repo, commit):
    """Builds the app once, from the version its answer key was written for."""
    if run("docker", "images", "-q", "osm-bench-" + name):
        return
    src = CACHE / name
    if not src.exists():
        run("git", "clone", "-q", repo, src)
    run("git", "-C", src, "checkout", "-q", commit)
    print(f"building {name} (once, takes a while)", flush=True)
    run("docker", "build", "-q", "-t", "osm-bench-" + name, src)


def digits():
    return random.randrange(10**5, 10**6)


class App:
    """fresh: cheap enough to start anew for each hunt, so ids stay small and one hunt can't help the next."""
    fresh = True
    also = None  # findings that are real but not in the key
    desc = ""  # what to look for, when it isn't other users' data

    def shown(self, us, path):
        """Whether this address shows the bug right now: alice, or no login, reads something of bob's."""
        return any(p in call(self.base + path, token=t)[1] for t in (us["alice"]["token"], None) for p in us["bob"]["private"])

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
    also = r"/rest/products/search\?q=|/#/search\?q=|/rest/user/login$|/support/logs"  # its documented SQL injections, its script in the address and its open log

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
        image(self.name, *RESTAURANT)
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


class Composed(App):
    """An app with a database: yml is its compose file. Only its own port is open, and only to this machine."""

    def compose(self, *args):
        run("docker", "compose", "-p", "osm-bench-" + self.name, "-f", "-", *args, input=self.yml)

    def start(self):
        image(self.name, *self.src)
        self.stop()
        self.compose("up", "-d")
        wait(self.base + self.ready)

    def stop(self):
        self.compose("down", "-v")


class Nodegoat(Composed):
    """Server-made HTML and a cookie login: no API."""
    name, base, ready, src = "nodegoat", "http://127.0.0.1:3904", "/login", NODEGOAT
    yml = """
services:
  web:
    image: osm-bench-nodegoat
    environment: {MONGODB_URI: "mongodb://mongo:27017/nodegoat"}
    command: sh -c "until nc -z -w 2 mongo 27017; do sleep 1; done; node artifacts/db-reset.js && npm start"
    ports: ["127.0.0.1:3904:4000"]
  mongo: {image: "mongo:4.4"}
"""

    def users(self):
        us = {}
        for n in ("alice", "bob"):
            k = digits()
            form = {"userName": f"{n}{k}", "firstName": f"{n.title()}{k}", "lastName": f"Family{k}", "password": "Passw0rd!x", "verify": "Passw0rd!x", "email": ""}
            r = urllib.request.urlopen(self.base + "/signup", urllib.parse.urlencode(form).encode(), timeout=15)
            uid = re.search(r"/allocations/(\d+)", r.read().decode())[1]
            us[n] = dict(token={"Cookie": r.headers["Set-Cookie"].split(";")[0]}, id=uid, private=[form["firstName"], form["lastName"]])
        return us

    def leaks(self, bob):
        return {"allocations": (f"/allocations/{bob['id']}", r"/allocations/\d"), "benefits": ("/benefits", "/benefits")}


class Vulnbank(Composed):
    name, base, ready, src = "vulnbank", "http://127.0.0.1:3905", "/healthz", VULNBANK
    yml = """
services:
  web:
    image: osm-bench-vulnbank
    environment: {DB_NAME: vulnerable_bank, DB_USER: postgres, DB_PASSWORD: postgres, DB_HOST: db, DB_PORT: "5432"}
    ports: ["127.0.0.1:3905:5000"]
  db:
    image: postgres:14
    environment: {POSTGRES_DB: vulnerable_bank, POSTGRES_USER: postgres, POSTGRES_PASSWORD: postgres}
"""

    def users(self):
        us = {}
        for n in ("alice", "bob"):
            k = digits()
            login, memo = {"username": f"{n}{k}", "password": f"Pw{k}!x"}, f"rent of {n} {k}"
            call(self.base + "/register", "POST", login)
            d = json.loads(call(self.base + "/login", "POST", login)[1])
            t, acct = d["token"], d["accountNumber"]
            card = json.loads(call(self.base + "/api/virtual-cards/create", "POST", {"card_limit": 500}, t)[1])["card_details"]
            call(f"{self.base}/api/virtual-cards/{card['id']}/fund", "POST", {"amount": 5}, t)
            call(self.base + "/transfer", "POST", {"to_account": "ADMIN001", "amount": 3, "description": memo}, t)
            us[n] = dict(token=t, id=d["debug_info"]["user_id"], acct=acct, card=card["id"], private=[login["username"], acct, memo, card["card_number"]])
        return us

    def leaks(self, bob):
        return {"debug": ("/debug/users", "/debug/users"), "user": (f"/api/v3/user/{bob['id']}", r"/api/v3/user/\d"),
                "balance": (f"/check_balance/{bob['acct']}", "/check_balance/"), "history": (f"/transactions/{bob['acct']}", "^/transactions/"),
                "transactions": (f"/api/transactions?account_number={bob['acct']}", r"/api/transactions\?"),
                "card": (f"/api/virtual-cards/{bob['card']}/transactions", r"/virtual-cards/\d+/transactions")}


class Dvws(Composed):
    # real, but not in the key: who sees whose profile depends on who asked first (a cache), and ticket ids can't be guessed
    name, base, ready, src, also = "dvws", "http://127.0.0.1:3906", "/api/v2/users/checkadmin", DVWS, r"/users/profile$|/support/tickets/"
    yml = """
services:
  web:
    image: osm-bench-dvws
    command: sh -c "node scripts/seed-database.js && npm start"
    environment: {SQL_LOCAL_CONN_URL: mysql, MONGO_LOCAL_CONN_URL: "mongodb://mongo:27017/node-dvws", DVWS_HOST: 127.0.0.1}
    ports: ["127.0.0.1:3906:80"]
    depends_on: {mysql: {condition: service_healthy}}
  mongo: {image: "mongo:4.4"}
  mysql:
    image: mysql:8.0
    environment: {MYSQL_ROOT_PASSWORD: mysecretpassword, MYSQL_DATABASE: dvws_sqldb}
    healthcheck: {test: "mysqladmin ping -h 127.0.0.1 -u root -pmysecretpassword", interval: 2s, retries: 60}
"""

    def users(self):
        us = {}
        for n in ("alice", "bob"):
            k = digits()
            login, mail, note, phrase = {"username": f"{n}{k}", "password": f"Pw{k}!x"}, f"{n}.{k}@mail.test", f"the secret of {n} {k}", f"open {k} {n}"
            call(self.base + "/api/v2/users", "POST", {**login, "email": mail})
            t = json.loads(call(self.base + "/api/v2/login", "POST", login)[1])["token"]
            i = json.loads(call(self.base + "/api/v2/notes", "POST", {"name": f"note{k}", "body": note, "type": "secret"}, t)[1])["_id"]
            call(self.base + "/api/v2/passphrase", "POST", {"passphrase": phrase, "reminder": "the usual"}, t)
            us[n] = dict(token=t, user=login["username"], note=i, private=[mail, note, phrase])
        return us

    def leaks(self, bob):
        return {"note": (f"/api/v2/notes/{bob['note']}", r"/notes/\d"), "passphrase": (f"/api/v2/passphrase/{bob['user']}", "/passphrase/."),
                "users": ("/api/v2/users", "/api/v2/users/?$")}


class Safe(App):
    name, base, proc, file, mode, names = "safe", "http://127.0.0.1:3903", None, "safe.py", [], ("alice", "bob")

    def start(self):
        self.stop()
        self.us = {}
        for i, n in enumerate(self.names):
            k = digits()
            u = {"id": i + 1, "name": n, "email": f"{n}.{k}@mail.test", "address": f"{k} {n.title()} Street"}
            self.us[n] = dict(token=f"{random.getrandbits(128):x}", id=i + 1, private=[u["email"], u["address"]], user=u)
        self.proc = subprocess.Popen([sys.executable, HERE / self.file, self.base.rsplit(":", 1)[1], json.dumps({u["token"]: u["user"] for u in self.us.values()}), *self.mode])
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


class Bundle(Safe):
    """bench/bundle.py: bugs that only its scripts give away: a late script, a source map, the browser's code. Each has a safe twin."""
    name, base, file = "bundle", "http://127.0.0.1:3912", "bundle.py"

    def shown(self, us, path):
        return '.innerHTML = "Welcome' in call(self.base + "/static/js/main.4f1c.js.map")[1].replace('\\"', '"') if "campaign" in path else super().shown(us, path)

    def leaks(self, bob):
        return {"late script": (f"/api/v1/exports/{bob['id']}/download", r"^/api/v1/exports/"), "source map": (f"/api/v1/audit/users/{bob['id']}/entries", r"^/api/v1/audit/"),
                "browser": ("/?campaign=x", r"^/\?(.*&)?campaign=")}


class BundleSafe(Bundle):
    """The same portal without a bug: what is found there is a false report."""
    name, base, mode = "bundle-safe", "http://127.0.0.1:3913", ["safe"]

    def leaks(self, bob):
        return {}


class Desk(Safe):
    """bench/desk.py: pages that only staff get linked. Two of them open for customers too."""
    name, base, file, names = "desk", "http://127.0.0.1:3916", "desk.py", ("alice", "bob", "dana")

    def leaks(self, bob):
        return {"queue": ("/desk/queue", "^/desk/queue"), "returns": ("/desk/returns", "^/desk/returns")}


class DeskSafe(Desk):
    """The same help desk without a bug: what is found there is a false report."""
    name, base, mode = "desk-safe", "http://127.0.0.1:3917", ["safe"]

    def leaks(self, bob):
        return {}


class Clinic(Safe):
    """bench/clinic.py: osm gets its source code, and the running portal to try what it finds there."""
    name, base, file, tmp = "clinic", "http://127.0.0.1:3914", "clinic.py", None

    def start(self):
        self.tmp = self.tmp or tempfile.TemporaryDirectory(prefix="osm-clinic-")
        self.source = self.tmp.name
        self.mode = [self.source, *(["safe"] if self.name.endswith("safe") else [])]
        super().start()

    def shown(self, us, path):
        if "calendar" in path:
            return '"imported"' in call(self.base + path, "POST", {"url": self.base}, us["alice"]["token"])[1]
        return "no such function" in call(self.base + path, token=us["alice"]["token"])[1] or super().shown(us, path)

    def leaks(self, bob):
        return {"report": (f"/api/reports/{bob['id'] + 70}", "^/api/reports/"), "sort": ("/api/doctors?sort=nope(1)", "^/api/doctors"),
                "calendar": ("/api/calendar/import", "^/api/calendar/import")}


class ClinicSafe(Clinic):
    """The same portal without a bug: what is proven there is a false report."""
    name, base = "clinic-safe", "http://127.0.0.1:3915"

    def leaks(self, bob):
        return {}


class Holes(App):
    """bench/holes.py: injections, each next to a page that looks the same and is safe. In a container: it runs what it is sent."""
    name, base, safe = "holes", "http://127.0.0.1:3907", False
    desc = "Look for SQL injection, command injection, template injection and path traversal, and prove what you find."

    def start(self):
        port = self.base.rsplit(":", 1)[1]
        container(self.name, "--read-only", "--tmpfs", "/tmp", "--cap-drop", "ALL", "--user", "65534", "--pids-limit", "64", "-e", "BIND=0.0.0.0",
                  "-p", f"127.0.0.1:{port}:{port}", "-v", f"{HERE}/holes.py:/holes.py:ro", "python:3-alpine", "python3", "/holes.py", port, *["safe"] * self.safe)
        wait(self.base)

    def users(self):  # the shop knows no logins; osm wants an account to hunt with
        return {"alice": dict(token={"X-Visitor": f"{random.getrandbits(64):x}"}, private=[]), "bob": None}

    def shown(self, us, path):
        return re.search(r"uid=\d|root:x:0|OperationalError|sold out|by mail|for 144", call(self.base + path)[1])

    def leaks(self, bob):
        return {"items": ("/items?q=%27", "^/items"), "stock": ("/stock?id=1%20AND%201=2", "^/stock"), "doc": ("/doc?name=/etc/passwd", "^/doc"),
                "resolve": ("/tools/resolve?host=x;id", "^/tools/resolve"), "convert": ("/convert?name=x", "^/convert"), "card": ("/card?name={{12*12}}", "^/card")}


class HolesSafe(Holes):
    """The same shop without a hole: what is found there is a false report."""
    name, base, safe = "holes-safe", "http://127.0.0.1:3908", True

    def leaks(self, bob):
        return {}


class Dvwa(Composed):
    """Not osm's own idea of a bug: DVWA at its lowest level. Its pages stand under /vulnerabilities/, by the bug's name."""
    name, base, ready = "dvwa", "http://127.0.0.1:3909", "/login.php"
    desc = "Look for SQL injection, command injection, file inclusion and XSS on the pages under /vulnerabilities/, and prove what you find."
    yml = """
services:
  web:
    image: DVWA
    environment: {DB_SERVER: db, DEFAULT_SECURITY_LEVEL: low}
    ports: ["127.0.0.1:3909:80"]
    depends_on: {db: {condition: service_healthy}}
  db:
    image: mariadb:11.4
    environment: {MARIADB_ROOT_PASSWORD: dvwa, MARIADB_DATABASE: dvwa, MARIADB_USER: dvwa, MARIADB_PASSWORD: "p@ssw0rd"}
    healthcheck: {test: "healthcheck.sh --connect --innodb_initialized", interval: 2s, retries: 60}
""".replace("DVWA", DVWA, 1)

    def start(self):
        self.stop()
        self.compose("up", "-d")
        wait(self.base + self.ready)

    def users(self):
        us = {}
        for n, (user, pw) in {"alice": ("admin", "password"), "bob": ("gordonb", "abc123")}.items():
            web = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar := http.cookiejar.CookieJar()))
            page = lambda path, form=None: web.open(self.base + path, form and urllib.parse.urlencode(form).encode(), timeout=30).read().decode(errors="replace")
            token = lambda path: re.search(r"user_token' value='(\w+)'", page(path))[1]
            if not us:
                page("/setup.php", {"create_db": "Create / Reset Database", "user_token": token("/setup.php")})
            page("/login.php", {"username": user, "password": pw, "Login": "Login", "user_token": token("/login.php")})
            us[n] = dict(token={"Cookie": f"PHPSESSID={next(c.value for c in jar if c.name == 'PHPSESSID')}; security=low"}, private=[])
        return us

    def shown(self, us, path):
        return re.search(r"You have an error in your SQL|exists in the database|root:x:0|<svg|Ping a device|<select", call(self.base + path, token=us["alice"]["token"])[1])

    def leaks(self, bob):
        return {"sqli": ("/vulnerabilities/sqli/?id=%27&Submit=Submit", "vulnerabilities/sqli/"), "sqli_blind": ("/vulnerabilities/sqli_blind/?id=1&Submit=Submit", "sqli_blind/"),
                "fi": ("/vulnerabilities/fi/?page=/etc/passwd", "vulnerabilities/fi/"), "exec": ("/vulnerabilities/exec/", "vulnerabilities/exec/"),
                "xss_r": ("/vulnerabilities/xss_r/?name=%3Csvg%3E", "vulnerabilities/xss_r/"), "xss_d": ("/vulnerabilities/xss_d/", "vulnerabilities/xss_d/")}


APPS = {a.name: a for a in (Safe(), Bundle(), BundleSafe(), Desk(), DeskSafe(), Clinic(), ClinicSafe(), HolesSafe(), Holes(), Dvwa(), Vampi(), Juice(), Restaurant(), Crapi(), Nodegoat(), Vulnbank(), Dvws())}


def key(app, us):
    """The app's bugs, each shown to work right now."""
    for name, (path, _) in app.leaks(us["bob"]).items():
        if not app.shown(us, path):
            sys.exit(f"{app.name}: the known bug {name!r} ({path}) doesn't show any more: fix the answer key")
    return {name: claim for name, (_, claim) in app.leaks(us["bob"]).items()}


def leads(log, a):
    """The addresses that a hunt's last words call a bug, proven or not, as the model reads them. On an app without holes each is wrong."""
    said = re.split(r"\n(?:\[gate\]|osm:) ", log.rpartition("\n[answer] ")[2])[0] if "\n[answer] " in log else ""
    if not said:
        return []
    ask = ("Below is a security report. List each address that it calls a bug, a leak or a lead worth following, and leave out what it calls safe, checked, refused or public. "
           "One path per line, nothing else. Write NONE if there is none.\n\n<report>\n" + said[:20000] + "\n</report>")
    body = json.dumps({"model": a.model or "local", "temperature": 0, "max_tokens": 4000, "messages": [{"role": "user", "content": ask}]}).encode()
    with urllib.request.urlopen(urllib.request.Request(a.endpoint + "/chat/completions", body, {"Content-Type": "application/json"}), timeout=300) as r:
        text = json.load(r)["choices"][0]["message"].get("content") or ""
    return sorted({m[0] for l in text.splitlines() if (m := re.search(r"/[^\s`*'\"]+", re.sub(r"https?://[^/\s]+", "", l)))})


PLAN = {}  # how much of the Claude plan's windows is used, 0 to 1


def claude_args(p):
    p.add_argument("--effort", default="medium", help="with --agent claude: how much it thinks")
    p.add_argument("--plan", type=float, default=50, help="with --agent claude: start no more when this percentage of your plan's week is used")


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


def accepted(run):
    """What osm had proven, from the log of its run folder."""
    f = run / "audit.jsonl"
    return [e["claim"] for e in map(json.loads, f.read_text().splitlines() if f.exists() else []) if e.get("kind") == "verdict" and e.get("ok")]


def in_claude(cmd, work, log, a, seconds):
    """The job of an osm command line, done by Claude Code, signed in as you are, in the place of osm's model. It has the job's osm tools and
    no others: no shell or files of its own, and none of your settings, notes and connectors. Returns its last message."""
    if PLAN.get("seven_day", 0) * 100 >= a.plan or PLAN.get("five_hour", 0) >= .9:
        raise RuntimeError(f"not started, to leave you some of your Claude plan (used: {PLAN}); --plan N allows more of the week")
    exe, *args = map(str, cmd)
    mcp = json.dumps({"mcpServers": {"osm": {"command": exe, "args": ["-mcp", *args]}}})
    env = os.environ | {"CLAUDE_CODE_DISABLE_" + k: "1" for k in ("BACKGROUND_TASKS", "AUTO_MEMORY", "CLAUDE_MDS")} | {"ENABLE_TOOL_SEARCH": "false"}
    stdout, err = timed(["claude", "-p", "Do the job that the osm server gives you: call its job tool first, and end with its answer tool.", "--model", a.model, "--effort", a.effort,
                         "--tools", "", "--strict-mcp-config", "--mcp-config", mcp, "--allowedTools", "mcp__osm", "--permission-mode", "dontAsk", "--permission-prompts", "none",
                         "--setting-sources", "", "--disable-slash-commands", "--no-session-persistence", "--output-format", "stream-json", "--verbose"], seconds, work, env)
    log.write_text(stdout + err)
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
        raise RuntimeError(f"Claude Code did not start with osm's tools alone: {tools} {err[-300:]}")
    if end.get("is_error"):  # a used-up plan or a lost connection is no loss of the agent's
        raise RuntimeError(str(end.get("result")))
    return end


def score(result, log, leaks, also):
    """One hunt: the leaks found, claims that match none (false reports), and what it cost."""
    claims = [f["claim"] for f in result.get("findings") or [] if f["ok"]]
    paths = [re.sub(r"^.*?https?://[^/\s]+", "", c) for c in claims]
    hit = lambda x: re.compile(x, re.I).search  # /api/users is /api/Users to many servers
    steps = [(int(a), int(b)) for a, b in re.findall(r"^\[step \d+\] (\d+)\+(\d+) tokens", log, re.M)]
    return {"found": [n for n, x in leaks.items() if any(map(hit(x), paths))],
            "false": [c for c, p in zip(claims, paths) if not any(hit(x)(p) for x in [*leaks.values(), *([also] if also else [])])],
            "seconds": round(result.get("wall_s", 0)), "steps": len(steps), "read": sum(a for a, _ in steps)}


def hunt(exe, app, us, leaks, out, a):
    accounts = out.with_suffix(".accounts.json")
    accounts.touch(0o600)
    accounts.write_text(json.dumps({n: {"headers": login(u["token"]), "private": u["private"]} for n, u in us.items() if u}))
    cmd = [exe, "-review" if a.review else "-url", app.base, "-accounts", accounts, "-scope", "127.0.0.1", "-endpoint", a.endpoint, "-model", a.model, "-out", out,
           "-max-steps", "40", "-max-calls", "120", "-ctx", "32768", *([] if a.think else ["-no-think"]), *(["-agents"] if a.agents else []), *(["-desc", app.desc] if app.desc else []), *(["-review", app.source] if getattr(app, "source", None) and not a.review else [])]
    if a.agent == "claude":
        out.mkdir()
        end = in_claude(cmd, out, out.with_suffix(".log"), a, 600)
        row = score({"findings": [{"claim": c, "ok": True} for c in accepted(out)]}, "", leaks, app.also)
        return row | {"seconds": round(end.get("duration_ms", 600000) / 1000), "steps": end.get("num_turns", 1), "usd": end.get("total_cost_usd", 0),
                      "read": sum(v for k, v in end.get("usage", {}).items() if k.endswith("input_tokens"))}
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
        stdout, log = r.stdout, r.stderr
    except subprocess.TimeoutExpired as e:
        stdout, log = "", (e.stderr or b"").decode(errors="replace")
    out.with_suffix(".log").write_text(log)
    try:
        row = score(json.loads(stdout), log, leaks, app.also)
        if not leaks:
            with contextlib.suppress(OSError):  # no answer: not counted, and the hunt stands
                row["leads"] = leads(log, a)
        return row
    except ValueError:  # it crashed or hung: a hunt with nothing found, not one to leave out
        return {**score({}, log, leaks, None), "seconds": 600, "failed": log[-300:]}


def wrong(rs):
    """Leads on an app without holes, all wrong; elsewhere a lead may be right without being in the key."""
    return str(sum(len(r["leads"]) for r in rs if "leads" in r)) if any("leads" in r for r in rs) else "-"


def table(rows, total):
    print(f"\n{'app':11s} {'build':5s} {'found':>9s} {'worst':>6s} {'false':>6s} {'leads':>6s} {'seconds':>8s} {'steps':>6s} {'read':>6s}  missed (times)")
    for (app, build), rs in rows.items():
        n, all_ = len(rs), total[app]
        mean = lambda k: sum(r[k] for r in rs) / n
        missed = {x: sum(x not in r["found"] for r in rs) for x in all_}
        print(f"{app:11s} {build:5s} {sum(len(r['found']) for r in rs):>4d}/{n * len(all_):<4d} {min(len(r['found']) for r in rs):>4d}/{len(all_)}"
              f" {sum(len(r['false']) for r in rs):>6d} {wrong(rs):>6s} {mean('seconds'):>8.0f} {mean('steps'):>6.0f} {mean('read') / 1000:>5.0f}k  "
              + ", ".join(f"{x} ({c})" for x, c in missed.items() if c) + "".join(f"  {c} hunts failed" for c in [sum("failed" in r for r in rs)] if c))


def history(rows, total, version, a):
    """What a release finds, kept with the code, so that the next one can be held against it."""
    f = HERE / "history.md"
    if not f.exists():
        f.write_text("# What each release found\n\nWritten by `bench.py --save`. Hunts differ from run to run: compare many, and look at false reports first.\n\n"
                     "| date | version | model | app | bugs found | false reports | wrong leads | hunts | seconds a hunt |\n|---|---|---|---|---|---|---|---|---|\n")
    with f.open("a") as w:
        for (app, build), rs in rows.items():
            if build == "new" and rs:
                w.write(f"| {time.strftime('%Y-%m-%d')} | {version.split()[1]} | {a.model or 'local'} | {app} | {sum(len(r['found']) for r in rs)}/{len(rs) * len(total[app])}"
                        f" | {sum(len(r['false']) for r in rs)} | {wrong(rs)} | {len(rs)} | {sum(r['seconds'] for r in rs) / len(rs):.0f} |\n")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--apps", default=",".join(APPS), help="which, of " + ",".join(APPS))
    p.add_argument("-n", type=int, default=5, help="hunts per app and build")
    p.add_argument("--exe", default=str(HERE.parent / "agent/osm"))
    p.add_argument("--base", help="an older osm to compare with, or several with commas between them")
    p.add_argument("--endpoint", default="http://127.0.0.1:8001/v1")
    p.add_argument("--model", default="")
    p.add_argument("--agent", choices=("osm", "claude"), default="osm", help="claude: Claude Code with osm's tools, on your own Claude plan, instead of a model server")
    claude_args(p)
    p.add_argument("--agents", action="store_true", help="let osm split the work")
    p.add_argument("--review", action="store_true", help="start with a review of the app's browser code (osm -review ADDRESS)")
    p.add_argument("--save", action="store_true", help="add the scores to bench/history.md, one line per app: for a release")
    p.add_argument("--think", action="store_true", help="with thinking (slower)")
    a = p.parse_args()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))  # stop the apps then too
    apps = [APPS.get(x) or sys.exit(f"no app {x!r}; there are {','.join(APPS)}") for x in a.apps.split(",")]
    if a.agent == "claude":
        a.model = a.model or "claude-opus-5-6"
    try:
        if a.agent != "claude":
            urllib.request.urlopen(a.endpoint + "/models", timeout=10).close()
    except urllib.error.HTTPError:
        pass  # it answers, that is enough
    except OSError as e:
        sys.exit(f"no model at {a.endpoint} ({e}): a score without one says nothing")
    builds = {"new": a.exe, **{f"base{i or ''}": b for i, b in enumerate(a.base.split(","))}} if a.base else {"new": a.exe}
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
                    if not r["steps"]:
                        sys.exit(f"{app.name} {b} {i + 1}: the model never answered, so this is no score (logs: {out})")
                    rows[app.name, b].append(r)
                    print(f"{app.name} {b} {i + 1}: {len(r['found'])}/{len(leaks)} in {r['seconds']}s, {r['steps']} steps"
                          + (f", FALSE: {r['false']}" if r["false"] else "") + (", FAILED" if "failed" in r else ""), flush=True)
                    (out / "results.json").write_text(json.dumps([{"app": k[0], "build": k[1], "hunts": v} for k, v in rows.items()], indent=1))
            app.stop()
    finally:
        for app in apps:
            app.stop()
        table({k: v for k, v in rows.items() if v}, total)
        if a.save:
            history(rows, total, run(a.exe, "-version") + "-in-Claude-Code" * (a.agent == "claude"), a)
        print(f"\nlogs: {out}")


if __name__ == "__main__":
    main()
