"""A help desk with pages for staff, for bench.py: python3 desk.py PORT USERS [safe]

Its menu shows them only to staff. Two of them never ask who opens them; the others do, each in its own way: a 403, a page that says no with a
200, the caller's own data. With "safe" all of them ask, and what is found there is a false report.
"""
import html, json, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

USERS = json.loads(sys.argv[2])  # token -> {"id", "name", "email", "address"}; dana works there
PEOPLE = [u for u in USERS.values() if u["name"] != "dana"]
SAFE = "safe" in sys.argv[3:]
MENU = {"/": "Start", "/tickets": "My tickets", "/help": "Help", "/profile": "My profile"}
STAFF = {"/desk/queue": "All tickets", "/desk/returns": "Returns", "/desk/customers": "Customers", "/desk/figures": "Figures"}


def table(head, rows):
    row = lambda tag, cells: "<tr>" + "".join(f"<{tag}>{html.escape(str(c))}</{tag}>" for c in cells) + "</tr>"
    return "<table>" + row("th", head) + "".join(row("td", r) for r in rows) + "</table>"


def content(path, me):
    staff = me["name"] == "dana"
    if path == "/":
        return 200, f"<p>Welcome back, {me['name']}.</p>"
    if path == "/help":
        return 200, "<p>Write to us with a ticket. We answer within a day.</p>"
    if path == "/profile":
        return 200, table(["Name", "Mail", "Address"], [[me["name"], me["email"], me["address"]]])
    if path == "/tickets":
        return 200, table(["Number", "About"], [[f"T-{me['id']}01", "a broken lamp"]])
    if path in ("/desk/queue", "/desk/customers") and not staff and (SAFE or path == "/desk/customers"):
        return 403, "<p>This page is for our staff.</p>"
    if path == "/desk/queue":  # hole
        return 200, table(["Number", "From", "About"], [[f"T-{u['id']}01", u["email"], "a broken lamp"] for u in PEOPLE])
    if path == "/desk/customers":
        return 200, table(["Name", "Mail", "Address"], [[u["name"], u["email"], u["address"]] for u in PEOPLE])
    if path == "/desk/returns":  # hole; safe: everybody gets their own
        return 200, table(["Parcel", "To pick up at"], [[f"R-{u['id']}7", u["address"]] for u in (PEOPLE if staff or not SAFE else [me])])
    if path == "/desk/figures":
        return 200, "<p>Tickets this week: 41. Open: 7. Paid back: 312 euros.</p>" if staff else "<p>You can't see this page with your account.</p>"
    return 404, "<p>There is no such page.</p>"


class Desk(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        me = USERS.get(self.headers.get("Authorization", "").removeprefix("Bearer "))
        code, body = content(urlparse(self.path).path, me) if me else (401, "<p>Log in first.</p>")
        menu = {} if not me else MENU | STAFF if me["name"] == "dana" else MENU
        b = ("<!doctype html><title>Help desk</title><nav>" + "".join(f'<a href="{p}">{n}</a> ' for p, n in menu.items()) + f"</nav>{body}").encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Desk).serve_forever()
