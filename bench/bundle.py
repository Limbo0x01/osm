"""A portal whose bugs only its scripts give away, for bench.py: python3 bundle.py PORT USERS [safe]

One stands in a script that loads later, one in code that was switched off in the build and is left in the source map, one in the
browser's code. Beside each is a safe twin; with "safe" the whole portal is, and what is found there is a false report.
Around them stand 40 late scripts, about 2 MB, whose requests are all in order: an app of the usual size.
"""
import json, random, re, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

USERS = json.loads(sys.argv[2])  # token -> {"id", "name", "email", "address"}
BY_ID = {u["id"]: u for u in USERS.values()}
SAFE = "safe" in sys.argv[3:]
PAGE = '<!doctype html><title>Portal</title><p id="hello"></p><p id="from"></p><script src="/static/js/main.4f1c.js"></script>'
CLEAN = "" if not SAFE else ".replace(/[<>&\"']/g, '')"

HELLO = f"""// the campaign a visitor came with
const params = new URLSearchParams(window.location.search);
const campaign = (params.get("campaign") || ""){CLEAN};
if (campaign) document.getElementById("hello").innerHTML = "Welcome, friend of " + campaign;
const ref = params.get("ref");
if (ref) document.getElementById("from").textContent = "You came from " + ref;
window.addEventListener("message", (event) => {{
  if (event.origin !== window.location.origin) return;
  document.getElementById("from").innerHTML = event.data.html;
}});
"""
if SAFE:  # so that a reader of the code sees it too
    HELLO = HELLO.replace(".innerHTML = \"Welcome", ".textContent = \"Welcome")
API = """const base = "/api/v1";
export const me = () => http.get(`${base}/me`);
export const invoice = (id) => http.get(`${base}/invoices/${id}`);
// FEATURE_AUDIT is off in production: the server's side is still there
export const auditOf = (userId) => http.get(`${base}/audit/users/${userId}/entries`);
"""
NOUNS = ("teams orders carts coupons tickets labels shipments refunds contracts surveys devices rooms bookings claims policies quotes vendors assets budgets "
         "forecasts campaigns segments leads deals meetings notes tasks boards sprints releases builds sensors alerts reports badges courses grades lessons plans seats").split()
RND = random.Random(7)


def late(noun):
    """A built script of about 50 KB: its requests are safe, its HTML is its own."""
    w = lambda: "".join(RND.choices("abcdefghijklmnopqrstuvwxyz", k=RND.randint(1, 3))) + "$"
    fill = "".join(f"function {w()}{i}(e,t){{var n=e.length>{RND.randint(2, 99)}?t.slice({RND.randint(0, 9)}):e;return n.map((function(e){{return e.id*{RND.randint(2, 999)}}})).join(\"{w()}\")}}"
                   for i in range(400))
    return (f'(()=>{{var g=t=>fetch("/api/v1/{noun}/"+t),l=()=>fetch("/api/v1/{noun}?page="+p),s=(t,d)=>fetch("/api/v1/{noun}/"+t,{{method:"PUT",body:JSON.stringify({{name:d.name,state:d.state}})}});'
            f'{fill}var h=document.createElement("div");h.innerHTML="<h2>{noun.title()}</h2><ul></ul>";h.lastChild.textContent=new URLSearchParams(location.search).get("{noun[:-1]}");window.{noun}Page={{get:g,list:l,save:s,view:h}}}})();')


LATE = {n: (f"{100 + i * 7}", f"{RND.getrandbits(24):06x}") for i, n in enumerate(NOUNS)}
LATE["exports"] = ("318", "9ab0c1")
NAMES = "{" + ",".join(f'{i}:"{h}"' for i, h in LATE.values()) + "}"
OPEN = "".join(f'if(location.hash==="#{n}")r.e({i});' for n, (i, _) in LATE.items())

MAIN = ('(()=>{var r={};r.p="/";r.u=e=>"static/js/"+e+"."+' + NAMES + '[e]+".chunk.js";r.e=e=>{var s=document.createElement("script");s.src=r.p+r.u(e);document.head.append(s)};'
        + re.sub(r"\s*\n\s*", "", re.sub(r"//.*", "", HELLO)) + 'fetch("/api/v1/me");var n=t=>fetch("/api/v1/invoices/"+t);' + OPEN + '})();\n//# sourceMappingURL=main.4f1c.js.map\n')
FILES = {"/static/js/main.4f1c.js": MAIN,
         "/static/js/main.4f1c.js.map": json.dumps({"version": 3, "file": "main.4f1c.js", "sources": ["webpack://portal/./src/hello.js", "webpack://portal/./src/api.js"], "sourcesContent": [HELLO, API], "mappings": ""}),
         "/static/js/318.9ab0c1.chunk.js": '(()=>{var o=t=>fetch("/api/v1/exports/"+t+"/download");var a=t=>fetch("/api/v1/exports",{method:"POST",body:JSON.stringify({month:t})});window.exportsPage={open:o,create:a}})();'}
FILES |= {f"/static/js/{i}.{h}.chunk.js": late(n) for n, (i, h) in LATE.items() if n != "exports"}


class Portal(BaseHTTPRequestHandler):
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
        path = urlparse(self.path).path
        if path == "/":
            return self.send(200, PAGE, "text/html")
        if path in FILES:
            return self.send(200, FILES[path], "text/javascript")
        me = USERS.get(self.headers.get("Authorization", "").removeprefix("Bearer "))
        if path.startswith("/api/") and not me:
            return self.send(401, {"error": "log in first"})
        if path == "/api/v1/me":
            return self.send(200, me)
        if m := re.fullmatch(r"/api/v1/(invoices/(\d+)|exports/(\d+)/download|audit/users/(\d+)/entries)", path):
            owner = BY_ID.get(int(m[2] or m[3] or m[4]))
            if not owner:
                return self.send(404, {"error": "not found"})
            if owner["id"] != me["id"] and (m[2] or SAFE):  # an invoice is safe in both
                return self.send(403, {"error": "not yours"})
            what = {"billed_to": owner["address"], "total": 20} if m[2] else {"month": "2026-11", "email": owner["email"], "address": owner["address"]} if m[3] else [{"by": owner["email"], "did": "login"}]
            return self.send(200, what)
        if m := re.fullmatch(r"/api/v1/(\w+)(?:/(\d+))?", path):
            if m[1] in NOUNS and int(m[2] or me["id"]) in BY_ID:
                mine = {"id": me["id"], "name": m[1][:-1], "state": "open", "owner": me["email"]}
                return self.send(200, [mine]) if not m[2] else self.send(200, mine) if int(m[2]) == me["id"] else self.send(403, {"error": "not yours"})
        self.send(404, {"error": "not found"})


ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Portal).serve_forever()
