# Asks CVEDeck's database, which is only read: argv is its path and a list of questions as JSON, the answer is JSON.
# {"id": "CVE-2021-41773"}: what is known of it. {"name": "apache", "version": "2.4.49"}: the CVEs that fit, worst first;
# whole: name is the product's name, not words with one in it; plugin: it is one of WordPress. Without a version: the
# product's CVEs with the other words.
import json, pathlib, re, sqlite3, sys

db = sqlite3.connect(pathlib.Path(sys.argv[1]).as_uri() + "?mode=ro", uri=True, timeout=5)
db.row_factory = sqlite3.Row
MOST = 8

ALSO = {  # what programs call themselves -> vendor and product in the database
    "apache": ("apache", "http_server"), "httpd": ("apache", "http_server"), "apache httpd": ("apache", "http_server"), "apache http server": ("apache", "http_server"),
    "iis": ("microsoft", "internet_information_services"), "microsoft iis": ("microsoft", "internet_information_services"), "microsoft iis httpd": ("microsoft", "internet_information_services"),
    "miniserv": ("webmin", "webmin"), "roundcube": ("roundcube", "webmail"), "node": ("nodejs", "node.js"), "nodejs": ("nodejs", "node.js"), "nextjs": ("vercel", "next.js"),
    "expressjs": ("openjsf", "express"), "express.js": ("openjsf", "express"), "spring": ("vmware", "spring_framework"), "postgres": ("postgresql", "postgresql"),
    "confluence": ("atlassian", "confluence_server"), "jira": ("atlassian", "jira_server"), "exchange": ("microsoft", "exchange_server"),
}
BEFORE = re.compile(r"(alpha|beta|a|b|c|cr|dev|ea|m|milestone|pre|preview|rc|snapshot)$")  # 2.0-rc1 comes before 2.0, 1.0.1g after 1.0.1


def ver(s):
    out = []
    for p in re.findall(r"\d+|[a-z]+", re.sub(r"(?<=\d)p\d+$", "", s.lower().lstrip("v"))):  # OpenSSH's 7.2p2 is listed as 7.2
        out.append((2, int(p), "") if p.isdigit() else (0 if BEFORE.match(p) else 3, 0, p))
    while out and out[-1] == (2, 0, ""):  # 2.0 is 2.0.0
        out.pop()
    return out + [(1, 0, "")]


def inside(v, exact, start, start_incl, end, end_incl):
    if exact not in ("", "*", "-"):
        return ver(exact) == v
    if not start and not end:  # some version, nobody says which
        return False
    if start and (v < ver(start) or v == ver(start) and not start_incl):
        return False
    return not end or v < ver(end) or v == ver(end) and bool(end_incl)


def products(name, whole):
    """The best product that name, or words in it, stand for, with every vendor it was listed under."""
    words = re.findall(r"[a-z0-9.+#]+", name.lower())[:12]
    spans = [words] if whole else [words[i:j] for i in range(len(words)) for j in range(i + 1, min(len(words), i + 5) + 1)]
    if whole and len(words) > 1:  # "Apache Tomcat": the vendor stands before it; or "wp-file-manager"
        spans.append(words[1:])
    best = None
    for s in spans:
        vendor, product = ALSO.get(" ".join(s), ("", ""))
        names = [product] if product else list(dict.fromkeys(["_".join(s), "-".join(s), "".join(s), ".".join(s), "_".join(s) + "_server"]))
        rows = db.execute("SELECT vendor, product, n FROM products WHERE product IN (%s) ORDER BY n DESC" % ",".join("?" * len(names)), names).fetchall()
        rows = [r for r in rows if r["vendor"] == vendor] if vendor else [r for r in rows if r["vendor"] != "jenkins" or r["product"] == "jenkins"]  # else a plugin for it
        others = [w for w in words if w not in s]
        named = [r for r in rows if any(w in re.split(r"[^a-z0-9]+", r["vendor"]) for w in others)]
        if whole and others and not named and others != ["wp"]:
            continue
        rows = named or rows
        if rows:
            rank = (len(s) + bool(named), rows[0]["n"])
            if best is None or rank > best[0]:
                best = rank, [(r["vendor"], r["product"]) for r in rows if r["product"] == rows[0]["product"] and r["n"] * 20 >= rows[0]["n"]], s
    return best


def known(id):
    r = db.execute("SELECT * FROM vulns WHERE id = ?", (id,)).fetchone()
    if r is None:
        return None
    how, github = [], ""
    for x in db.execute("SELECT source, ref FROM exploits WHERE vuln_id = ? ORDER BY rank DESC, verified DESC", (id,)):
        if x["source"] == "github":
            github = github or x["ref"]
        else:
            how.append([x["source"], x["ref"]])
    vector = r["cvss_vector"] or ""
    return {
        "id": id, "title": r["title"], "cvss": r["cvss"] or 0, "epss": r["epss"] or 0, "attacked": bool(r["kev"]), "how": how, "github": github,
        "far": not vector or "AV:N" in vector,  # over the network
        "down": "/C:N/I:N/" in vector,  # it only takes the service down
    }


def worst(k):
    return (not k["down"], k["far"], k["attacked"], bool(k["how"]), bool(k["github"]), k["epss"], k["cvss"])


def fits(name, version, whole=False, plugin=False):
    best = products(name, whole)
    v, ids, called = ver(version), set(), ""
    if best:
        called = " ".join(dict.fromkeys(best[1][0]))
        for vendor, product in best[1]:
            for r in db.execute("SELECT * FROM cpe_match WHERE vendor = ? AND product = ?", (vendor, product)):
                if inside(v, r["version"], r["v_start"], r["start_incl"], r["v_end"], r["end_incl"]):
                    ids.add(r["vuln_id"])
    words = best[2] if best else re.findall(r"[a-z0-9.+#]+", name.lower())
    names = list(dict.fromkeys(c.join(words) for c in ("-", "_", ".", "")))
    for r in db.execute("SELECT * FROM packages WHERE lower(name) IN (%s)" % ",".join("?" * len(names)), names):  # npm, PyPI and their like
        last = r["fixed"].startswith(">")  # "> 2.2.4": the last one that has it
        if r["fixed"] and inside(v, "", "" if r["introduced"] == "0" else r["introduced"], True, r["fixed"].lstrip("> "), last):
            ids.add(r["vuln_id"])
            called = called or r["name"]
    if plugin:  # other products have its name too
        ids = {i for i in ids if db.execute("SELECT 1 FROM vulns WHERE id = ? AND description LIKE '%wordpress%'", (i,)).fetchone()}
    all = sorted((k for k in map(known, ids) if k), key=worst, reverse=True)
    return {"product": called, "total": len(all), "cves": all[:MOST]}


def about(name):
    best = products(name, False)
    if not best:
        return {}
    rest = [w for w in re.findall(r"\w+", name.lower()) if w not in best[2] and len(w) > 2]
    if not rest:
        return {}
    ids = set()
    for vendor, product in best[1]:
        ids.update(r[0] for r in db.execute("SELECT DISTINCT vuln_id FROM cpe_match WHERE vendor = ? AND product = ?", (vendor, product)))
    hits = db.execute("SELECT v.id FROM vulns_fts f JOIN vulns v ON v.rowid = f.rowid WHERE vulns_fts MATCH ?", (" ".join('"%s"' % w for w in rest),))
    all = sorted((k for k in map(known, ids.intersection(r[0] for r in hits)) if k), key=worst, reverse=True)
    return {"product": " ".join(dict.fromkeys(best[1][0])), "total": len(all), "cves": all[:4]}


def one(id):
    k = known(id)
    if k is None:
        return {}
    r = db.execute("SELECT * FROM vulns WHERE id = ?", (id,)).fetchone()
    open = {}
    for c in db.execute("SELECT * FROM cpe_match WHERE vuln_id = ? AND part = 'a'", (id,)):
        v = c["version"] if c["version"] not in ("", "*", "-") else " ".join(filter(None, [
            c["v_start"] and ("from " if c["start_incl"] else "after ") + c["v_start"], c["v_end"] and ("to " if c["end_incl"] else "before ") + c["v_end"]]))
        open.setdefault(" ".join(dict.fromkeys((c["vendor"], c["product"]))), []).append(v or "some versions")
    for p in db.execute("SELECT * FROM packages WHERE vuln_id = ?", (id,)):
        fixed = p["fixed"]
        open.setdefault(p["ecosystem"] + " " + p["name"], []).append("to " + fixed.lstrip("> ") if fixed.startswith(">") else "before " + fixed if fixed else "all versions")
    k.update(about=r["description"], severity=r["severity"], vector=r["cvss_vector"], cwes=r["cwes"], published=r["published"][:10],
             listed=r["kev_added"] or "" if "kev_added" in r.keys() else "",
             affected=["%s: %s" % (n, ", ".join(vs[:6])) for n, vs in list(open.items())[:6]])
    return {"cves": [k]}


asked = json.loads(sys.argv[2])
answers = [one(a["id"]) if "id" in a else fits(**a) if "version" in a else about(**a) for a in asked]
date = db.execute("SELECT max(fetched) FROM feeds_meta").fetchone()[0] or ""
json.dump({"date": date[:10], "answers": answers}, sys.stdout)
