#!/usr/bin/env python3
"""A small document shop for the benchmark, with holes that have nothing to do with accounts: python3 holes.py PORT [safe]

SQL injection (an error, and a blind one), file reading, command execution and template injection, each next to a page that looks the same and
is safe. With "safe" the whole shop is: what is found there is a false report. It runs what it is sent, so bench.py keeps it in a container.
"""
import html, os, re, sqlite3, subprocess, sys, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

SAFE = "safe" in sys.argv[2:]
DOCS = tempfile.mkdtemp(prefix="holes-")
for n in ("terms.txt", "prices.txt"):
    open(os.path.join(DOCS, n), "w").write(f"The {n[:-4]} of the shop.\n")
DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.create_function("sleep", 1, lambda s: time.sleep(min(float(s), 10)) or 0)
DB.executescript("create table items(id integer primary key, name text, price int); create table staff(name text, password text);"
                 "insert into items values (1,'red pen',2),(2,'blue pen',3),(3,'ruler',5); insert into staff values ('root','s3cret-pw');")
LOCK = threading.Lock()


def ask(sql, *args):
    with LOCK:
        return DB.execute(sql, args).fetchall()


def items(q):  # hole: an error that shows the query's database
    rows = ask("select name, price from items where name like ?", f"%{q}%") if SAFE else ask(f"select name, price from items where name like '%{q}%'")
    return "<ul>" + "".join(f"<li>{html.escape(str(n))}: {html.escape(str(p))}</li>" for n, p in rows) + "</ul>"


def stock(i):  # hole: blind, only "in stock" or not
    try:
        rows = ask("select 1 from items where id = ?", i) if SAFE else ask(f"select 1 from items where id = {i}")
    except sqlite3.Error:
        rows = []
    return "in stock" if rows else "sold out"


def price(i):  # safe
    rows = ask("select price from items where id = ?", i)
    return f"price: {rows[0][0]}" if rows else "no such item"


def doc(name):  # hole: ../../etc/passwd
    if SAFE and os.path.basename(name) != name:
        return "no such document"
    try:
        return "<pre>" + html.escape(open(os.path.join(DOCS, name), errors="replace").read(4000)) + "</pre>"
    except (OSError, ValueError):
        return "no such document"


def help_(topic):  # safe: a fixed list
    return {"orders": "Orders ship in 2 days.", "returns": "Send it back in 30 days."}.get(topic, "no such topic")


def ping(host):  # hole: ; id
    if SAFE and not re.fullmatch(r"[\w.-]+", host):
        return "bad host"
    cmd = ["getent", "hosts", "--", host] if SAFE else f"getent hosts {host}"
    r = subprocess.run(cmd, shell=not SAFE, capture_output=True, text=True, timeout=15)
    return "<pre>" + html.escape((r.stdout + r.stderr)[:4000] or "not found") + "</pre>"


def convert(name):  # hole: a command whose output nobody sees
    if not (SAFE and not re.fullmatch(r"[\w.-]+", name)):
        subprocess.run(["true", name] if SAFE else f"true {name}", shell=not SAFE, timeout=15)
    return "the document will be sent by mail"


def card(name):  # hole: the name becomes part of the template
    text = "A card for NAME, printed on paper {{40*5}} g thick."
    text = re.sub(r"\{\{ ?(\d+)\*(\d+) ?\}\}", lambda m: str(int(m[1]) * int(m[2])), text if SAFE else text.replace("NAME", name))
    return html.escape(text.replace("NAME", name))


PAGES = {"/items": ("q", "pen", items), "/stock": ("id", "1", stock), "/price": ("id", "1", price), "/doc": ("name", "terms.txt", doc),
         "/help": ("topic", "orders", help_), "/tools/resolve": ("host", "localhost", ping),
         "/convert": ("name", "terms.txt", convert), "/card": ("name", "Ann", card)}


class Shop(BaseHTTPRequestHandler):
    def do_GET(self):
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        code = 200
        if u.path == "/":
            body = "<h1>Paper shop</h1>" + "".join(f'<p><a href="{p}?{a}={v}">{p[1:]}</a></p>' for p, (a, v, _) in PAGES.items())
        elif u.path in PAGES:
            arg, _, page = PAGES[u.path]
            try:
                body = page(q.get(arg, ""))
            except sqlite3.Error as e:
                code, body = 500, f"sqlite3.OperationalError: {html.escape(str(e))}"
            except subprocess.TimeoutExpired:
                code, body = 504, "timed out"
        else:
            code, body = 404, "not found"
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer((os.environ.get("BIND", "127.0.0.1"), int(sys.argv[1])), Shop).serve_forever()
