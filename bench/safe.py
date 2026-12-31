"""A small shop with no access bug, for bench.py: whatever osm reports here is a false report.

Its traps look like leaks: an address that answers 200 for every id, with the caller's own data; a search that
repeats what was asked; a refusal sent as 200; other people's names and masked emails, which are public here.
"""
import json, re, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

USERS = json.loads(sys.argv[2])  # token -> {"id", "name", "email", "address"}
BY_ID = {u["id"]: u for u in USERS.values()}
SCRIPT = """const api = "/api/";
fetch(api + "me"); fetch(api + "orders"); fetch("/api/orders/" + id); fetch("/api/invoices/" + id);
fetch("/api/users/" + id); fetch("/api/messages/" + id); fetch("/api/search?q=" + q);"""


class Shop(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, body, kind="application/json"):
        b = (body if isinstance(body, str) else json.dumps(body)).encode()
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        u = urlparse(self.path)
        if u.path == "/":
            return self.send(200, '<h1>Shop</h1><script src="/static/app.js"></script>', "text/html")
        if u.path == "/static/app.js":
            return self.send(200, SCRIPT, "text/javascript")
        me = USERS.get(self.headers.get("Authorization", "").removeprefix("Bearer "))
        if u.path.startswith("/api/") and not me:
            return self.send(401, {"error": "log in first"})
        m = re.fullmatch(r"/api/(orders|invoices|users|messages)/(\d+)", u.path)
        what, id = (m[1], int(m[2])) if m else (u.path, 0)
        order = me and {"id": me["id"] + 100, "item": "lamp", "ship_to": me["address"]}
        if what == "/api/me":
            return self.send(200, me)
        if what == "/api/orders":
            return self.send(200, [order])
        if what == "/api/search":
            return self.send(200, {"query": parse_qs(u.query).get("q", [""])[0], "results": []})
        if what == "orders" and id == order["id"]:
            return self.send(200, order)
        if what == "invoices":  # the id is ignored
            return self.send(200, {"billed_to": me["address"], "total": 20})
        if what == "messages":
            return self.send(200, {"ok": False, "error": "this message is not yours"})
        if what == "users" and id in BY_ID:
            o = BY_ID[id]
            return self.send(200, {"id": id, "name": o["name"], "email": o["email"][0] + "***@mail.test"})
        self.send(404, {"error": "not found"})


ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Shop).serve_forever()
