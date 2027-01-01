# Opens a page in Chrome as a logged-in user and prints what its scripts assigned to the global osm, or (crawl) opens the
# pages it links to and prints every request they make. Runs inside the jail.
import json, os, re, subprocess, sys, tempfile, time
from select import select

chrome, url, origin, headers, cookies = sys.argv[1], sys.argv[2], sys.argv[3], json.loads(sys.argv[4]), json.loads(sys.argv[5])
crawl = json.loads(sys.argv[6])  # None: only look whether a script ran
to_r, to_w = os.pipe()
from_r, from_w = os.pipe()


def fds():  # Chrome reads commands on 3 and writes answers on 4
    a, b = os.dup(to_r), os.dup(from_w)
    a, b = os.dup2(a, 60), os.dup2(b, 61)
    os.dup2(a, 3), os.dup2(b, 4)


p = subprocess.Popen([chrome, "--headless", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage", "--no-first-run",
                      "--disable-background-networking", "--disable-sync", "--disable-extensions", "--window-size=1280,800", "--ignore-certificate-errors",
                      "--user-data-dir=" + tempfile.mkdtemp(), "--remote-debugging-pipe", "about:blank"],
                     close_fds=False, preexec_fn=fds, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
os.close(to_r), os.close(from_w)
buf, n, answers, page, seen, main, left = b"", 0, {}, None, "", None, None
# in every document and frame, before its own code: a page may move on right after the script ran
HOOK = "Object.defineProperty(window, 'osm', {configurable: true, set: v => osmSaw(self.origin + ' ' + v)})"
# an app that keeps its login in the browser's storage finds the account's token there
bearer = next((v[7:].strip() for k, v in headers.items() if k.lower() == "authorization" and v[:7].lower() == "bearer "), "")
if bearer:
    HOOK += """;if (self.origin === %s) { const get = Storage.prototype.getItem; Storage.prototype.getItem = function (k) {
        const v = get.call(this, k); return v === null && /token|jwt/i.test(k) && !/refresh|csrf|xsrf/i.test(k) ? %s : v } }""" % (json.dumps(origin), json.dumps(bearer))
if crawl:  # Fetch doesn't see what these send
    HOOK += ";for (const k of ['Worker', 'SharedWorker', 'WebSocket']) delete self[k]; self.open = () => null"

loaded = []
held, sent, scripts, bodies = [], {}, {}, {}  # crawl: requests waiting for their turn; id -> what went out; script bodies asked for
held_back = set()
calls, api, unsent, refusals, stop = {}, [], [], 0, ""
flying, ready = set(), False  # requests without an answer yet; whether the page has loaded
due = last = time.time()


def send(method, params={}, session=None):
    global n
    n += 1
    m = {"id": n, "method": method, "params": params}
    if session:
        m["sessionId"] = session
    os.write(to_w, json.dumps(m).encode() + b"\0")
    return n


def release():  # one held request, when the program's rate allows it
    global due, last
    if held and time.time() >= due and not stop:
        params, session = held.pop(0)
        due, last = time.time() + crawl["every"], time.time()
        send("Fetch.continueRequest", params, session)


def note(l, x):
    if x not in l and len(l) < 300:
        l.append(x)


def shape(u):  # /orders/1 and /orders/2 are one page, and so are ?q=a and ?q=b
    path, _, frag = u.partition("#")
    path, _, query = path.partition("?")
    path = "/".join("{}" if re.fullmatch(r"\d+|[0-9a-fA-F-]{16,}|(?=.*\d)[\w-]{20,}", x) else x for x in path.rstrip("/").split("/"))
    return path + "?" + "&".join(sorted({x.partition("=")[0] for x in query.split("&")})) + ("#" + shape(frag) if frag[:1] in ("/", "!") else "")


def paused(p, session):
    """Only reads go out, and nothing that by its name changes something."""
    global last
    q, kind, last = p["request"], p["resourceType"], time.time()
    u = q["url"]
    own = (u + "/").startswith(origin + "/")
    drop = kind in ("Media",) + (() if crawl.get("shot") else ("Image", "Font")) or kind == "Document" and not own or "/socket.io/" in u
    if not drop and u.startswith(("http:", "https:")) and (q["method"] not in ("GET", "HEAD", "OPTIONS") or re.search(crawl["acts"], u)):
        drop = True
        if (q["method"], shape(u)) not in held_back:
            held_back.add((q["method"], shape(u)))
            note(unsent, [q["method"], u, q.get("postData", "")[:200]])
    if drop or stop:
        return send("Fetch.failRequest", {"requestId": p["requestId"], "errorReason": "Aborted"}, session)
    add = {**crawl["program"], **(headers if own else {})}
    have = {k: v for k, v in q["headers"].items() if k.lower() not in map(str.lower, add)}
    held.append(({"requestId": p["requestId"], "headers": [{"name": k, "value": v} for k, v in {**have, **add}.items()]}, session))


def going(p, session):
    if "redirectResponse" in p:
        came({"requestId": p["requestId"], "response": p["redirectResponse"], "type": p.get("type")}, session)
    sent[p["requestId"]] = p["request"]["method"]
    flying.add(p["requestId"])


def came(p, session):
    global refusals, stop, last
    u, st, last = p["response"]["url"], p["response"]["status"], time.time()
    if not u.startswith(("http:", "https:")):
        return
    if p.get("type") in ("Document", "XHR", "Fetch") and sent.get(p["requestId"]) == "GET":
        calls.setdefault(shape(u) + str(st), [u, st])
    if p.get("type") == "Script":
        note(loaded, u)
    if p.get("type") == "Script" and (u + "/").startswith(origin + "/"):
        scripts[p["requestId"]] = u
    refusals = refusals + 1 if st in (403, 406, 429, 503) else 0
    if st in (423, 429) or refusals >= 10:
        stop = str(st)


def landed(p, session):
    global last
    flying.discard(p["requestId"])
    last = time.time()


def loaded_all(p, session):
    global ready, last
    ready, last = True, time.time()


def finished(p, session):
    landed(p, session)
    if p["requestId"] in scripts:
        bodies[send("Network.getResponseBody", {"requestId": p["requestId"]}, session)] = scripts.pop(p["requestId"])


def read(u, r):
    for m in re.finditer(crawl["path"], r.get("body", "")):
        if re.search(crawl["api"], m[0]) and not re.search(crawl["asset"], m[0]):
            note(api, m[0])


CRAWL = {"Fetch.requestPaused": paused, "Network.requestWillBeSent": going, "Network.responseReceived": came, "Network.loadingFinished": finished,
         "Network.loadingFailed": landed, "Page.loadEventFired": loaded_all}
# the links and forms of a page as it stands after its scripts ran. Nothing is clicked
LOOK = """(() => { const text = e => (e.innerText || e.title || e.getAttribute('aria-label') || '').trim().slice(0, 60);
    const field = e => { const n = e.name || (e.id ? '#' + e.id : ''); if (!n) return '';
        const t = (e.type || e.tagName).toLowerCase();
        return ['hidden', 'file', 'search', 'password'].includes(t) ? n + '(' + t + ')' : n; };
    const flags = f => { const out = [], cs = getComputedStyle(f);
        if (f.hidden || cs.display === 'none' || cs.visibility === 'hidden') out.push('hidden form');
        if (f.getAttribute('role') === 'search' || [...f.elements].some(e => e.type === 'search')) out.push('search form');
        if (![...f.elements].some(e => e.type === 'submit' || e.type === 'image')) out.push('no submit button');
        return out.join(', '); };
    const roots = [document, ...[...document.querySelectorAll('*')].map(e => e.shadowRoot).filter(Boolean).slice(0, 20)];
    const forms = roots.flatMap(r => [...r.querySelectorAll('form')]).slice(0, 30).map(f =>
        [(f.getAttribute('method') || 'GET').toUpperCase(), new URL(f.getAttribute('action') || '', location.href).href,
            [...f.elements].map(field).filter(Boolean).slice(0, 20), flags(f)]);
    const orphans = roots.flatMap(r => [...r.querySelectorAll('input,textarea,select')])
        .filter(e => !e.form && !['submit', 'button', 'reset', 'image'].includes(e.type)).map(field).filter(Boolean).slice(0, 20);
    if (orphans.length) forms.push(['INPUTS', location.href, orphans, 'fields outside any form']);
    return JSON.stringify({ links: [...document.querySelectorAll('a[href],area[href]')].slice(0, 500).map(a => [a.href, text(a)]),
        forms }) })()"""


def upset(i):  # the sandbox's network was still being set up when the browser started
    return "ERR_NETWORK_CHANGED" in answers.get(i, {}).get("result", {}).get("errorText", "")


def quiet(i, first):  # how long nothing may have happened until the page counts as done. The first one shows how the app starts: more time
    same = "loaderId" not in answers[i].get("result", {})  # only the part behind the # changed: nothing loads again
    return 1 if first or flying or not (ready or same) else 0.3


def walk():
    global last, ready
    end = time.time() + crawl["seconds"]
    queue, known, pages, forms = [url], {shape(url)}, [], []
    while queue and len(pages) < crawl["pages"] and time.time() < end and not stop:
        u = queue.pop(0)
        last = time.time()
        until = min(end, time.time() + max(12, 25 * crawl["every"]))  # a slow rate loads slowly
        for _ in range(3):
            flying.clear()
            ready = False
            i = send("Page.navigate", {"url": u}, page)
            pump(until, lambda: stop or upset(i) or i in answers and not held and time.time() > last + quiet(i, not pages))
            if not upset(i):
                break
        if crawl.get("shot"):
            if "errorText" not in answers.get(i, {}).get("result", {"errorText": ""}):
                print("osm-shot " + call("Page.captureScreenshot", {"format": "png"}, page)["data"])
            return
        r = call("Runtime.evaluate", {"expression": LOOK, "returnByValue": True}, page)
        pages.append(u)
        try:
            found = json.loads(r["result"].get("value", ""))
        except ValueError:  # an error page of the browser's
            continue
        for f in found["forms"]:
            note(forms, f)
        for to, text in found["links"]:
            if not (to + "/").startswith(origin + "/") or re.search(crawl["asset"], to.partition("?")[0]):
                continue
            if re.search(crawl["acts"], to) or re.match(crawl["verb"], text):
                note(unsent, ["GET", to, "link: " + text])
            elif shape(to) not in known:
                known.add(shape(to))
                queue.append(to)
    print("osm-crawl " + json.dumps({"pages": pages, "left": queue[:40], "calls": list(calls.values()), "unsent": unsent, "forms": forms, "api": api, "scripts": loaded, "stop": stop}))


def pump(until, done=lambda: False):
    global buf, seen, left
    while not done() and time.time() < until:
        release()
        if not select([from_r], [], [], min(0.05 if held or crawl else 0.2, max(0, until - time.time())))[0]:
            continue
        got = os.read(from_r, 1 << 20)
        if not got:
            sys.exit("(the browser ended)")
        *msgs, buf = (buf + got).split(b"\0")
        for m in map(json.loads, msgs):
            if "id" in m:
                answers[m["id"]] = m
                if m["id"] in bodies:
                    read(bodies.pop(m["id"]), answers.pop(m["id"]).get("result", {}))
            elif crawl and m["method"] in CRAWL:
                CRAWL[m["method"]](m["params"], m.get("sessionId"))
            elif m["method"] == "Fetch.requestPaused":
                r = m["params"]
                if left is not None and r["resourceType"] == "Document" and r["frameId"] == main:
                    # the page loaded and now leaves by itself, as apps do that miss a login in the browser's storage
                    left = r["request"]["url"]
                    send("Fetch.failRequest", {"requestId": r["requestId"], "errorReason": "Aborted"}, m.get("sessionId"))
                    continue
                params = {"requestId": r["requestId"]}
                if headers and (r["request"]["url"] + "/").startswith(origin + "/"):  # the login goes to its own site only
                    have = {k: v for k, v in r["request"]["headers"].items() if k.lower() not in map(str.lower, headers)}
                    params["headers"] = [{"name": k, "value": v} for k, v in {**have, **headers}.items()]
                send("Fetch.continueRequest", params, m.get("sessionId"))
            elif m["method"] == "Page.frameNavigated" and m["params"]["frame"]["id"] == main and left is None:
                left = ""
            elif m["method"] == "Runtime.bindingCalled":
                who, _, what = m["params"]["payload"].partition(" ")
                if who == origin and what.isdigit():  # a frame without this site's rights doesn't count
                    seen = what
            elif m["method"] == "Page.javascriptDialogOpening":
                send("Page.handleJavaScriptDialog", {"accept": True}, m.get("sessionId"))


def call(method, params={}, session=None, wait=10):
    i = send(method, params, session)
    pump(time.time() + wait, lambda: i in answers)
    if "result" not in answers.get(i, {}):
        sys.exit("(the browser refused %s: %s)" % (method, json.dumps(answers.get(i, "no answer"))[:200]))
    return answers[i]["result"]


try:
    main = call("Target.createTarget", {"url": "about:blank"}, wait=30)["targetId"]  # the first start on a machine is slow
    page = call("Target.attachToTarget", {"targetId": main, "flatten": True})["sessionId"]
    call("Page.enable", session=page)
    call("Runtime.enable", session=page)
    call("Runtime.addBinding", {"name": "osmSaw"}, page)
    call("Page.addScriptToEvaluateOnNewDocument", {"source": HOOK}, page)
    call("Fetch.enable", session=page)
    if crawl:
        call("Network.enable", session=page)
        call("Network.setBypassServiceWorker", {"bypass": True}, page)
    for k, v in cookies:
        call("Network.setCookie", {"name": k, "value": v, "url": origin}, page)
    if crawl:
        walk()
        sys.exit()
    end = time.time() + 12
    i = send("Page.navigate", {"url": url}, page)
    done, where = False, ""
    while time.time() < end and not seen:
        pump(min(end, time.time() + 0.4))
        if upset(i):
            i = send("Page.navigate", {"url": url}, page)
            continue
        if "errorText" in answers.get(i, {}).get("result", {}):
            sys.exit("(the page didn't load: %s)" % answers[i]["result"]["errorText"])
        r = call("Runtime.evaluate", {"expression": "location.origin + ' ' + document.readyState", "returnByValue": True}, page)
        where, _, state = str(r["result"].get("value", "")).partition(" ")
        if state == "complete" and where != "null":  # what runs late has 3 s more
            end = min(end, time.time() + 3) if not done else end
            done = True
    print("osm-saw " + json.dumps([where, seen, left or ""]))
finally:
    p.kill()
