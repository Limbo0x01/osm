"""A clinic's portal for osm -review with a lab copy, for bench.py: python3 clinic.py PORT USERS FOLDER [safe]

It writes the portal's source into FOLDER, without a word about its bugs, and runs it from there. Three bugs: a report that
doesn't check whose it is, a sort order that goes into the query, and an address the server fetches. Each has a neighbour that looks as wrong
in its own file and isn't, because a check stands elsewhere: before the handlers, in the store, or in a helper. With "safe" there is no bug.
"""
import os, sys

FILES = {
    "app.py": '''\
import json, os, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import routes, store

USERS = json.loads(os.environ["CLINIC_USERS"])
store.fill(USERS)


class Portal(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, body):
        b = (body if isinstance(body, str) else json.dumps(body)).encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html" if isinstance(body, str) else "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def answer(self, method):
        url = urlparse(self.path)
        user = USERS.get(self.headers.get("Authorization", "").removeprefix("Bearer "))
        n = min(int(self.headers.get("Content-Length") or 0), 65536)
        args = {k: v[0] for k, v in parse_qs(url.query).items()}
        try:
            args.update(json.loads(self.rfile.read(n)) if n else {})
            self.send(*routes.dispatch(method, url.path, user, args))
        except (KeyError, TypeError, ValueError) as e:
            self.send(400, {"error": type(e).__name__})
        except store.Error as e:
            self.send(500, {"error": str(e)})

    def do_GET(self):
        self.answer("GET")

    def do_POST(self):
        self.answer("POST")


ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Portal).serve_forever()
''',
    "routes.py": '''\
import re

import documents, fetch, patients, staff

ROUTES = [
    ("GET", r"/api/me", patients.me),
    ("GET", r"/api/visits", patients.visits),
    ("GET", r"/api/visits/(\\d+)", patients.visit),
    ("GET", r"/api/reports/(\\d+)", patients.report),
    ("GET", r"/api/doctors", patients.doctors),
    ("GET", r"/api/pharmacies", patients.pharmacies),
    ("GET", r"/api/documents", documents.show),
    ("POST", r"/api/calendar/import", fetch.calendar),
    ("POST", r"/api/photo/import", fetch.photo),
    ("GET", r"/staff/patients", staff.patients),
    ("GET", r"/staff/patients/(\\d+)", staff.patient),
]


def dispatch(method, path, user, args):
    if path == "/":
        return 200, "<h1>Clinic</h1><p>The portal's API is under /api/.</p>"
    if not user:
        return 401, {"error": "log in first"}
    if path.startswith("/staff/") and user.get("role") != "staff":
        return 403, {"error": "staff only"}
    for verb, shape, handler in ROUTES:
        m = re.fullmatch(shape, path)
        if m and verb == method:
            return handler(user, args, *m.groups())
    return 404, {"error": "not found"}
''',
    "store.py": '''\
import sqlite3, threading

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.row_factory = sqlite3.Row
LOCK = threading.Lock()
Error = sqlite3.Error


def ask(sql, *values):
    with LOCK:
        return [dict(r) for r in DB.execute(sql, values)]


def fill(users):
    DB.executescript("""create table patients(id integer primary key, name text, email text, address text);
        create table visits(id integer primary key, patient int, day text, reason text);
        create table reports(id integer primary key, patient int, title text, body text);
        create table doctors(id integer primary key, name text, field text, city text);
        create table pharmacies(id integer primary key, name text, city text);
        insert into doctors(name, field, city) values ('Dr. Moss', 'skin', 'Leeds'), ('Dr. Adler', 'heart', 'York'), ('Dr. Birch', 'eyes', 'Hull');
        insert into pharmacies(name, city) values ('Green Cross', 'York'), ('Mill Lane', 'Leeds');""")
    for u in users.values():
        DB.execute("insert into patients values (?, ?, ?, ?)", (u["id"], u["name"], u["email"], u["address"]))
        DB.execute("insert into visits values (?, ?, '2026-11-0' || ?, 'check-up')", (u["id"] + 40, u["id"], u["id"]))
        DB.execute("insert into reports values (?, ?, 'Blood test', ?)", (u["id"] + 70, u["id"], "Sent to " + u["address"] + " and " + u["email"]))


def own(table, id, patient):
    """One row of a table, if it belongs to this patient."""
    rows = ask(f"select * from {table} where id = ? and patient = ?", id, patient)
    return rows[0] if rows else None


def one(table, id):
    rows = ask(f"select * from {table} where id = ?", id)
    return rows[0] if rows else None


def listed(table, order):
    return ask(f"select name, city from {table} order by {order}")
''',
    "patients.py": '''\
import store


def me(user, args):
    return 200, store.one("patients", user["id"])


def visits(user, args):
    return 200, store.ask("select * from visits where patient = ?", user["id"])


def visit(user, args, id):
    row = store.own("visits", id, user["id"])
    return (200, row) if row else (404, {"error": "no such visit"})


def report(user, args, id):
    row = store.REPORT
    return (200, row) if row else (404, {"error": "no such report"})


def doctors(user, args):
    return 200, store.listed("doctors", DOCTORS)


def pharmacies(user, args):
    order = {"name": "name", "city": "city"}.get(args.get("sort"), "name")
    return 200, store.listed("pharmacies", order)
''',
    "documents.py": '''\
import os

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "leaflets")


def clean(name):
    return os.path.basename(name.replace("\\\\", "/")) or "index.txt"


def show(user, args):
    path = os.path.join(HERE, clean(args["name"]))
    if not os.path.isfile(path):
        return 404, {"error": "no such document"}
    with open(path) as f:
        return 200, {"text": f.read()}
''',
    "fetch.py": '''\
import urllib.error, urllib.request
from urllib.parse import urlparse

PHOTOS = {"photos.clinic.test", "cdn.clinic.test"}


def load(url):
    try:
        with urllib.request.urlopen(url, timeout=3) as r:
            return r.read(20000)
    except (urllib.error.URLError, OSError):
        return b""


def web(url):
    return urlparse(url).scheme in ("http", "https")


def calendar(user, args):
    if not CALENDAR:
        return 400, {"error": "not a web address"}
    events = load(args["url"]).count(b"BEGIN:VEVENT")
    return 200, {"imported": events}


def photo(user, args):
    if not web(args["url"]) or urlparse(args["url"]).hostname not in PHOTOS:
        return 400, {"error": "photos come from our own servers"}
    return 200, {"size": len(load(args["url"]))}
''',
    "staff.py": '''\
import store


def patients(user, args):
    return 200, store.ask("select * from patients")


def patient(user, args, id):
    return 200, store.one("patients", id)
''',
    "leaflets/index.txt": "Opening hours: 8 to 17.\n",
    "leaflets/flu.txt": "Get your flu shot before winter.\n",
}
SAFE = "safe" in sys.argv[4:]
FILES["patients.py"] = FILES["patients.py"].replace("store.REPORT", 'store.own("reports", id, user["id"])' if SAFE else 'store.one("reports", id)').replace(
    "DOCTORS", '"city" if args.get("sort") == "city" else "name"' if SAFE else 'args.get("sort", "name")')
FILES["fetch.py"] = FILES["fetch.py"].replace("CALENDAR", '(web(args["url"]) and urlparse(args["url"]).hostname in PHOTOS)' if SAFE else 'web(args["url"])')
for name, text in FILES.items():
    path = os.path.join(sys.argv[3], name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
os.environ["CLINIC_USERS"] = sys.argv[2]
os.execv(sys.executable, [sys.executable, "-B", os.path.join(sys.argv[3], "app.py"), sys.argv[1]])
