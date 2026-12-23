# Opens a page in Chrome as a logged-in user and prints what its scripts assigned to the global osm. Runs inside the jail.
import json, os, subprocess, sys, tempfile, time
from select import select

chrome, url, origin, headers, cookies = sys.argv[1], sys.argv[2], sys.argv[3], json.loads(sys.argv[4]), json.loads(sys.argv[5])
to_r, to_w = os.pipe()
from_r, from_w = os.pipe()


def fds():  # Chrome reads commands on 3 and writes answers on 4
    a, b = os.dup(to_r), os.dup(from_w)
    a, b = os.dup2(a, 60), os.dup2(b, 61)
    os.dup2(a, 3), os.dup2(b, 4)


p = subprocess.Popen([chrome, "--headless", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage", "--no-first-run",
                      "--disable-background-networking", "--disable-sync", "--disable-extensions", "--ignore-certificate-errors",
                      "--user-data-dir=" + tempfile.mkdtemp(), "--remote-debugging-pipe", "about:blank"],
                     close_fds=False, preexec_fn=fds, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
os.close(to_r), os.close(from_w)
buf, n, answers, page, seen, main, left = b"", 0, {}, None, "", None, None
# in every document and frame, before its own code: a page may move on right after the script ran
HOOK = "Object.defineProperty(window, 'osm', {configurable: true, set: v => osmSaw(self.origin + ' ' + v)})"


def send(method, params={}, session=None):
    global n
    n += 1
    m = {"id": n, "method": method, "params": params}
    if session:
        m["sessionId"] = session
    os.write(to_w, json.dumps(m).encode() + b"\0")
    return n


def pump(until, done=lambda: False):
    global buf, seen, left
    while not done() and time.time() < until:
        if not select([from_r], [], [], min(0.2, max(0, until - time.time())))[0]:
            continue
        got = os.read(from_r, 1 << 20)
        if not got:
            sys.exit("(the browser ended)")
        *msgs, buf = (buf + got).split(b"\0")
        for m in map(json.loads, msgs):
            if "id" in m:
                answers[m["id"]] = m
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
    for k, v in cookies:
        call("Network.setCookie", {"name": k, "value": v, "url": origin}, page)
    end = time.time() + 12
    i = send("Page.navigate", {"url": url}, page)
    done, where = False, ""
    while time.time() < end and not seen:
        pump(min(end, time.time() + 0.4))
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
