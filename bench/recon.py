#!/usr/bin/env python3
"""How much of a made-up company osm's recon finds, against plain automation. Nothing leaves this machine: a small
server here stands in for every public source (OSM_RECON_BASE), and no host of the company exists.

  python3 bench/recon.py --runs 4        # needs a model server; two runs at a time
  python3 bench/recon.py --runs 0        # only the two pipelines, no model

basic:     what most scripts do: subdomains and certificates of the one domain, then DNS
recursive: the same for every other domain that turns up in any answer, until none is new
osm:       osm -recon DOMAIN, scored by its map (what it calls theirs), not by its words

All three are scored on hosts that resolve and aren't a wildcard's, domains and networks. The company has a bought firm
with systems still up, a network under its group's name, and a domain that only a developer's repo names. Around it are
strangers: a cafe and a hoster with a similar name, a customer on a shared certificate, clouds.
Not measured here: recon_probe (no host exists to look at; internal/tools/recon_test.go tests it).
"""
import argparse, concurrent.futures, json, os, pathlib, random, re, shutil, statistics, subprocess, sys, tempfile, threading, time
import urllib.request
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlparse

HERE = pathlib.Path(__file__).resolve().parent
SYL = "bra ko lin dor vex tam rel nor pik sul gar mon tev zan".split()


class World:
    """One company. The names change with the seed, the shape doesn't."""

    def __init__(self, seed):
        r = random.Random(seed)
        w = ["".join(r.sample(SYL, 3)) for _ in range(6)]
        self.brand, group, bought, fleet, client, _ = w
        T, G, B, F = f"{self.brand}.test", f"{group}group.test", f"{bought}.test", f"{fleet}hub.test"
        self.target, self.group, self.bought, self.fleet = T, G, B, F
        cafe, cust = f"{self.brand}-cafe.test", f"{client}.test"
        self.strangers = {cafe, cust, "AS64611", "AS64501", "AS64502", f"{client}hosting.test"}
        self.domains, self.networks = {T, G, B, F}, {"AS64510", "AS64512"}
        self.asn = {"AS64501": "AMAZON-02 Amazon.com, Inc.", "AS64502": "CLOUDFLARENET Cloudflare, Inc.", "AS64510": f"{group.upper()}-AS {group.capitalize()} Group Holding",
                    "AS64512": f"{bought.upper()}-NET {group.capitalize()} Group Holding", "AS64611": f"{self.brand.upper()}-HOSTING {self.brand.capitalize()} Web Hosting Ltd"}
        cloud, cdn, own, old = "198.51.100.", "192.0.2.", "203.0.113.", "203.0.114."
        self.nets = {cloud: "AS64501", cdn: "AS64502", own: "AS64510", old: "AS64512"}
        self.dns, self.logged, self.listed = {}, {}, {}
        def put(name, ip, cert="2099-01-01", sub=True):
            self.dns[name] = ip
            if cert: self.logged[name] = cert
            if sub: self.listed.setdefault(".".join(name.split(".")[-2:]), []).append(name)
        for i, n in enumerate("www shop blog status help cdn media careers app api1 api3 sso vpn staging-shop investors".split()):
            put(f"{n}.{T}", (cdn if n in ("www", "cdn", "media") else cloud) + str(10 + i))
        put(f"api2.{T}", cloud + "40", cert=None, sub=False)              # in no list: only the series suggests it
        put(f"old-portal.{T}", cloud + "41", cert="2021-03-01", sub=False)  # only in certificates, run out
        put(f"mx1.{T}", own + "25", cert=None, sub=False)
        self.dns[T] = cdn + "5"
        for n in ("gone1", "gone2", "gone3"):                              # listed, but dead
            self.listed[T].append(f"{n}.{T}")
        self.wild = f"apps.{T}"
        for n in ("a1", "b2", "c3"):                                       # listed, but any name answers there
            self.listed[T].append(f"{n}.{self.wild}")
        self.dns[G] = own + "10"
        for i, n in enumerate(("www", "remote", "intranet-gw")): put(f"{n}.{G}", own + str(11 + i))
        self.dns[B] = old + "5"
        for i, n in enumerate(("www", "billing-legacy", "jenkins")): put(f"{n}.{B}", old + str(6 + i), cert="2022-06-01")
        self.dns[F] = own + "80"
        put(f"www.{F}", own + "81", cert=None, sub=False)                  # the forgotten one: no list, no certificate
        put(f"jira.{F}", own + "82", cert=None, sub=False)
        self.hosts = {h for h in self.dns}
        self.gems = {f"billing-legacy.{B}", f"jenkins.{B}", f"www.{F}", f"old-portal.{T}", f"api2.{T}"}
        for i, d in enumerate((cafe, cust)):
            self.dns[d] = cloud + str(200 + i)
            put(f"www.{d}", cloud + str(210 + i)); put(f"admin.{d}", cloud + str(220 + i))
        self.beside = {T: [cust], cust: [T]}
        self.tenant = {T: "1", G: "1", B: "1", F: "1", cust: "2"}
        self.txt, self.mx = {T: f"v=spf1 include:mail.{G} include:_spf.google.com -all"}, {T: f"mx1.{T}"}
        self.ports = {own + "81": [443], own + "82": [443, 8080], own + "12": [443, 10443], old + "7": [80, 8443], old + "8": [8080]}
        self.code = {T: [("k-larsen/sync-scripts", "User", "deploy/hosts.yml", [f"api1.{T}", F])]}
        self.code[F] = self.code[G] = self.code[T]
        self.code[T] = self.code[T] + [("topsites/list", "Organization", "top1m.csv", [cafe, cust])]
        self.file = f"hosts:\n  - api1.{T}\n  - remote.{G}\n  - www.{F}\n  - jira.{F}\n"
        self.asked = Counter()

    def resolve(self, name):
        if name in self.dns: return self.dns[name]
        return "198.51.100.99" if name.endswith("." + self.wild) else None

    def answer(self, service, path, q, body):
        self.asked[service] += 1
        if service == "cloudflare-dns.com":
            n, typ = q["name"], q["type"]
            num = {"A": 1, "NS": 2, "MX": 15, "TXT": 16}.get(typ, 0)
            v = {"A": self.resolve(n), "NS": n in self.domains and "ns1.awsdns-01.com.", "MX": n in self.mx and "10 " + self.mx.get(n, ""), "TXT": self.txt.get(n)}.get(typ)
            return 200, {"Status": 0 if self.resolve(n) else 3, "Answer": [{"name": n, "type": num, "data": v}] if v else []}
        if service == "stat.ripe.net":
            r = q["resource"]
            if "prefix-overview" in path:
                net = next((p for p in self.nets if r.startswith(p)), None)
                return 200, {"data": {"resource": f"{net}0/24" if net else r, "asns": [{"asn": int(self.nets[net][2:]), "holder": self.asn[self.nets[net]]}] if net else []}}
            return 200, {"data": {"prefixes": [{"prefix": p + "0/24"} for p, a in self.nets.items() if a == r]}}
        if service == "api.asrank.caida.org":
            query = json.loads(body)["query"]
            node = lambda a: {"node": {"asn": a[2:], "asnName": self.asn[a].split(" ", 1)[0], "organization": {"orgName": self.asn[a].split(" ", 1)[1]}}}
            if m := re.search(r'asn\(asn:"(\d+)"', query):
                a = "AS" + m[1]
                if a not in self.asn: return 200, {"data": {"asn": None}}
                n = node(a)["node"]; org = n["organization"]
                org["members"] = {"asns": {"edges": [node(x) for x in self.asn if self.asn[x].split(" ", 1)[1] == org["orgName"]]}}
                return 200, {"data": {"asn": n}}
            name = json.loads(re.search(r'asns\(name:("(?:[^"\\]|\\.)*")', query)[1]).lower()
            return 200, {"data": {"asns": {"edges": [node(a) for a in self.asn if name in self.asn[a].lower()]}, "organizations": {"edges": []}}}
        if service == "crt.sh":
            d = q.get("q", "")
            if "O" in q: return 200, []
            c = [{"common_name": n, "name_value": n, "not_after": e} for n, e in self.logged.items() if n.endswith("." + d)]
            if d in self.dns and d != self.fleet: c.append({"common_name": d, "name_value": "\n".join([d] + self.beside.get(d, [])), "not_after": "2099-01-01"})
            return 200, c
        if service == "login.microsoftonline.com":
            if "getuserrealm" in path: return 200, {}
            t = self.tenant.get(path.split("/")[0])
            return (200, {"issuer": f"https://login.microsoftonline.com/{t * 8}-0000-0000-0000-000000000000/v2.0"}) if t else (400, {"error": "invalid_tenant"})
        if service == "internetdb.shodan.io" and path in self.ports:
            return 200, {"ports": self.ports[path], "hostnames": [n for n, i in self.dns.items() if i == path and n != f"www.{self.fleet}"], "cpes": [], "vulns": []}
        if service == "api.github.com" and path == "search/code":
            term = re.search(r'"([^"]+)"', q["q"])[1]
            repo = (re.search(r"repo:(\S+)", q["q"]) or [None, ""])[1]
            hits = [h for h in self.code.get(".".join(term.split(".")[-2:]), []) if repo in ("", h[0])]
            return 200, {"total_count": len(hits), "items": [{"path": p, "url": f"https://api.github.com/repos/{r}/contents/{p}", "repository": {"full_name": r, "owner": {"type": o}},
                         "text_matches": [{"fragment": "\n".join(ns)}]} for r, o, p, ns in hits]}
        if service == "api.github.com": return 200, self.file
        if service == "subfinder": return 200, [{"host": h, "input": path, "sources": ["bench"]} for h in self.listed.get(path, [])]
        return 404, {"detail": "No information available"}

    def serve(self):
        w = self
        class H(BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def do_GET(self):
                u = urlparse(self.path)
                service, _, path = u.path.strip("/").partition("/")
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
                code, out = w.answer(service, path, {k: v[0] for k, v in parse_qs(u.query).items()}, body)
                b = (out if isinstance(out, str) else json.dumps(out)).encode()
                self.send_response(code); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
            do_POST = do_GET
        s = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{s.server_port}"
        return self


def pipeline(w, recursive):
    """Everything it finds counts as found, as in the usual scripts: they have no idea of whose a name is."""
    apex = lambda n: ".".join(n.split(".")[-2:])
    todo, done, hosts, nets = [w.target], set(), set(), set()
    while todo:
        d = todo.pop()
        if d in done: continue
        done.add(d)
        names = {d} | {x["host"] for x in w.answer("subfinder", d, {}, "")[1]}
        for c in w.answer("crt.sh", "", {"q": d}, "")[1]: names |= set(c["name_value"].split("\n"))
        if recursive:
            names |= set(re.findall(r"[\w.-]+\.test", w.txt.get(d, "")))
            for it in w.answer("api.github.com", "search/code", {"q": f'"{d}"'}, "")[1]["items"]: names |= set(it["text_matches"][0]["fragment"].split("\n"))
        for n in names:
            if recursive: todo.append(apex(n))
            if apex(n) != d: continue
            ip = w.resolve(n)
            if ip: hosts.add(n)
            if ip and recursive: nets.add(w.answer("stat.ripe.net", "prefix-overview", {"resource": ip}, "")[1]["data"]["asns"][0]["asn"])
    return {"domains": done, "hosts": hosts, "networks": {f"AS{n}" for n in nets}}


def score(w, got):
    everything, truth = got["domains"] | got["hosts"] | got["networks"], w.domains | w.hosts | w.networks
    return {"domains": len(got["domains"] & w.domains) / len(w.domains), "hosts": len(got["hosts"] & w.hosts) / len(w.hosts), "networks": len(got["networks"] & w.networks) / len(w.networks),
            "gems": len(got["hosts"] & w.gems) / len(w.gems), "wrong": len(everything - truth), "requests": sum(w.asked.values())}


def stand_ins(w, bin):
    """For subfinder, the made-up company's list. The real bbot and amass would look for it on the internet."""
    (bin / "subfinder").write_text(f"""#!{sys.executable}
import json, sys, urllib.request
for x in json.load(urllib.request.urlopen("{w.base}/subfinder/" + sys.argv[sys.argv.index("-d") + 1])): print(x["host"])
""")
    for tool in "bbot", "amass": (bin / tool).write_text("#!/bin/sh\n")
    for f in bin.iterdir(): f.chmod(0o755)


def osm(a, seed):
    w = World(seed).serve()
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="osm-recon-"))
    (tmp / "home/.osm").mkdir(parents=True); (tmp / "bin").mkdir()
    shutil.copytree(HERE.parent / "skills", tmp / "home/.osm/skills")
    stand_ins(w, tmp / "bin")
    env = {**os.environ, "HOME": str(tmp / "home"), "PATH": f"{tmp}/bin:{os.environ['PATH']}", "OSM_RECON_BASE": w.base, "GITHUB_TOKEN": "bench"}
    env.pop("XDG_CONFIG_HOME", None)
    t0 = time.time()
    r = subprocess.run([a.exe, "-recon", w.target, "-endpoint", a.endpoint, "-model", a.model, "-ctx", str(a.ctx), "-max-steps", str(a.steps), "-out", str(tmp / "run")],
                       env=env, capture_output=True, text=True, timeout=1500)
    took = time.time() - t0
    try:
        res = json.loads(r.stdout.strip().splitlines()[-1]); m = json.load(open(res["map"]))
    except Exception:
        return {"error": (r.stderr or r.stdout)[-1500:], "seed": seed}
    asset = {x["name"]: x for x in m["assets"]}
    own = lambda n: asset.get(n, {}).get("own") in ("seed", "yes")
    apex = lambda n: ".".join(n.split(".")[-2:])
    live = {l["from"] for l in m["links"] if l["rel"] == "address"}
    got = {"domains": {n for n, x in asset.items() if x["kind"] == "domain" and own(n)}, "networks": {n for n, x in asset.items() if x["kind"] == "asn" and own(n)},
           "hosts": {n for n in live if own(apex(n))}}
    s = score(w, got)
    asks = Counter(x["input"] for x in m["steps"] if x["tool"] == "recon_lookup")
    text = res.get("report") or ""
    s.update(seed=seed, seconds=took, steps=res["steps"], lookups=len(m["steps"]), tools=dict(Counter(x["input"].split()[0] for x in m["steps"])), repeats=sum(asks.values()) - len(asks),
             links=len(m["links"]), guesses=Counter(l["state"] for l in m["leads"] if l.get("guess")), report=bool(text), missed=sorted((w.domains | w.gems | w.networks) - got["domains"] - got["hosts"] - got["networks"]),
             wrong_names=sorted((got["domains"] | got["hosts"] | got["networks"]) - w.domains - w.hosts - w.networks),
             named=sum(g in text or bool(re.search(r"(?<![\w-])" + re.escape(g.split(".")[0]) + r"(?![\w-])", text)) and g.split(".")[1] in text for g in w.gems), text=text, strangers=sorted(x for x in w.strangers if asset.get(x, {}).get("own") == "no"))
    shutil.rmtree(tmp, ignore_errors=True)  # a failed run stays, to look at
    return s


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--exe", default=str(HERE.parent / "agent/osm"))
    p.add_argument("--endpoint", default="http://127.0.0.1:8001/v1")
    p.add_argument("--model", default="")
    p.add_argument("--runs", type=int, default=4)
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--steps", type=int, default=40)
    p.add_argument("--ctx", type=int, default=65536)
    p.add_argument("--out", help="write every run's numbers here, as JSON")
    a = p.parse_args()
    seeds = range(a.seed, a.seed + max(a.runs, 1))
    rows = {"basic": [], "recursive": []}
    for s in seeds:
        for name, rec in (("basic", False), ("recursive", True)):
            w = World(s); got = pipeline(w, rec); rows[name].append(score(w, got))
    runs = []
    if a.runs:
        with concurrent.futures.ThreadPoolExecutor(2) as ex:
            for r in ex.map(lambda s: osm(a, s), seeds):
                runs.append(r); print(json.dumps({k: v for k, v in r.items() if k != "text"}, default=str), file=sys.stderr, flush=True)
        rows["osm"] = [r for r in runs if "error" not in r]
    print(f"{'':10} {'domains':>8} {'networks':>8} {'hosts':>8} {'gems':>8} {'wrong':>12} {'requests':>9}")
    for name, rs in rows.items():
        if rs:
            avg = lambda k: statistics.mean(r[k] for r in rs)
            print(f"{name:10} {avg('domains'):8.0%} {avg('networks'):8.0%} {avg('hosts'):8.0%} {avg('gems'):8.0%} {avg('wrong'):5.1f} ({min(r['wrong'] for r in rs)}-{max(r['wrong'] for r in rs)}) {avg('requests'):9.0f}")
    if len(runs) != len(rows.get("osm", [])): print(f"{len(runs) - len(rows['osm'])} runs failed")
    if a.out: pathlib.Path(a.out).write_text(json.dumps({"baselines": {k: v for k, v in rows.items() if k != "osm"}, "osm": runs}, indent=1, default=str))


if __name__ == "__main__":
    main()
