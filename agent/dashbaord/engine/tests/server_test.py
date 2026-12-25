"""The engine as a process: python3 server_test.py path/to/osm-graph. Speaks the protocol from docs/PROTOCOL.md by itself."""
import json, os, signal, socket, struct, subprocess, sys, tempfile, threading, time

EXE = sys.argv[1]
OBSERVED, HYPOTHESIS = 0, 2


def frame(producer, seq, records):
    strings = {"": 0}
    s = lambda x: strings.setdefault(x, len(strings))
    recs = b""
    for op, a_type, a, rel, b_type, b, state in records:
        recs += struct.pack("<4B9I", op, 0, state, 90, s(a_type), s(a), s(b_type), s(b), s(rel), s("test"), s("scan-1"), s("ev-1"), 1798100000)
    raw = [x.encode() for x in strings]
    pad = lambda b: b + b"\0" * (-len(b) % 8)
    lens, text = pad(struct.pack(f"<{len(raw)}I", *map(len, raw))), pad(b"".join(raw))
    return struct.pack("<4I2Q", 0x0146474F, len(raw), len(records), len(text), producer, seq) + lens + text + recs


class Client:
    def __init__(self, d):
        self.s = socket.socket(socket.AF_UNIX)
        self.s.connect(d + "/sock")

    def call(self, kind, body):
        self.s.sendall(struct.pack("<IB3x", len(body), kind) + body)
        n, k = struct.unpack("<IB3x", self.read(8))
        return k, self.read(n)

    def read(self, n):
        b = b""
        while len(b) < n:
            c = self.s.recv(n - len(b))
            assert c, "the engine hung up"
            b += c
        return b

    def ask(self, *words):
        k, b = self.call(2, b"".join(struct.pack("<I", len(w.encode())) + w.encode() for w in words))
        return json.loads(b) if k == 0x82 else (k, b.decode())


def start(d):
    p = subprocess.Popen([EXE, "serve", d], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert "sock" in p.stdout.readline(), p.stderr.read()
    return p


def host(i):
    return (2, "subdomain", f"h{i}.acme.test", "RESOLVES_TO", "ip", f"10.0.{i // 250}.{i % 250}", OBSERVED)


def ask(scale=1.0, flags=0, version=0, picked=0, px=0, py=0, find="", only=0):
    return struct.pack("<6d2Q2i2IQ", 0, 0, scale, 1e6, px, py, picked, version, 800, 600, flags, 0, only) + find.encode()


def scene(c, **k):
    kind, b = c.call(3, ask(**k))
    assert kind == 0x83, b
    h = struct.unpack_from("<10I4f2Q5d2I2I2d6I3d2I", b)
    return dict(same=h[1], nodes=h[7], version=h[14], size=len(b), live=h[21], news=h[22], raw=b, hidden=h[23], still=h[27], focus=h[24], picked=h[15], x=h[10], y=h[11], how=h[28], found=h[29], can=h[30], fresh=h[31], missing=h[32], reach=h[35], pixel=h[37], spots=h[2])


# The first answer after an edit or a mark may still be the old picture, if the last one took long to make: ask again, as a viewer does.
def soon(c, want, **k):
    s, until = scene(c, **k), time.time() + 10
    k.pop("flags", None)
    while any(s[n] != v for n, v in want.items()):
        assert time.time() < until, (want, {n: s[n] for n in want})
        time.sleep(0.02)
        s = scene(c, **k)
    return s


# A picture while the graph grows: it follows, no viewer gets a broken one, and without news it is only a head.
with tempfile.TemporaryDirectory() as d:
    p = start(d)
    c = Client(d)
    assert scene(c)["nodes"] == 0
    assert c.call(3, b"short")[0] == 0xFE and c.call(3, ask(scale=float("nan")))[0] == 0xFE
    broken = []

    def look():
        try:
            v = Client(d)
            for i in range(400):
                scene(v, scale=0.5 + i % 40, flags=i % 4)
        except Exception as e:
            broken.append(e)

    ts = [threading.Thread(target=look) for _ in range(4)]
    [t.start() for t in ts]
    for n in range(100):
        assert c.call(1, frame(9, n + 1, [host(n * 20 + k) for k in range(20)]))[0] == 0x81
        time.sleep(0.01)
    [t.join() for t in ts]
    assert not broken, broken
    until = time.time() + 20
    while (s := scene(c))["nodes"] != 4000:
        assert time.time() < until, s
        time.sleep(0.1)
    again = scene(c, flags=4, version=s["version"])
    assert again["same"] == 1 and again["size"] == 200

    # What an agent does now: shown at once, named by its node, and over when it hangs up.
    a = Client(d)
    assert a.call(4, b"n\tsubdomain\th1.acme.test\nn\tsubdomain\tnobody.test\nl\thttp_request GET /\n")[0] == 0x81
    now = scene(c, flags=4, version=s["version"])
    assert (now["same"], now["live"], now["news"]) == (0, 1, 1) and b"http_request GET /h1.acme.test" in now["raw"]
    a.s.close()
    time.sleep(0.2)
    assert scene(c, flags=4, version=now["version"])["live"] == 0
    p.send_signal(signal.SIGTERM)
    assert p.wait(20) == 0 and os.path.getsize(d + "/layout") > 4000 * 32


# Without animation, or in the look of a 16-bit game: at once, for every viewer, after a restart, and for the graph beside it.
def kept(name, flag, file, top):
    d = top + "/a.graph"
    p = start(d)
    c = Client(d)
    assert c.call(1, frame(1, 1, [host(0)]))[0] == 0x81
    v = scene(c)
    assert v[name] == 0
    assert scene(c, flags=flag)[name] == 1
    s = scene(Client(d), flags=4, version=v["version"])
    assert (s["same"], s[name]) == (0, 1)
    assert Client(d).call(4, b"n\tsubdomain\th0.acme.test\n")[0] == 0x81 and scene(c)[name] == 1
    p.send_signal(signal.SIGTERM)
    p.wait(20)
    for d in (d, top + "/b.graph"):
        p = start(d)
        c = Client(d)
        assert scene(c)[name] == 1, d
        if d.endswith("b.graph"):
            assert scene(c, flags=flag)[name] == 0 and not os.path.exists(top + "/" + file)
            os.makedirs(top + "/c.graph", exist_ok=True)
            p2 = start(top + "/c.graph") # two graphs are open: turned off in one, it is off in the other, whose viewer hears of it
            c2 = Client(top + "/c.graph")
            v = scene(c2)["version"]
            assert scene(c, flags=flag)[name] == 1
            s = scene(c2, flags=4, version=v)
            assert (s["same"], s[name]) == (0, 1)
            assert scene(c2, flags=flag)[name] == 0 and scene(c)[name] == 0
            p2.send_signal(signal.SIGTERM)
            p2.wait(20)
        p.send_signal(signal.SIGTERM)
        p.wait(20)


for what in (("still", 1024, "graph-still"), ("pixel", 1 << 18, "graph-16bit")):
    with tempfile.TemporaryDirectory() as top:
        kept(*what, top)

# What the user does with a node is there for every viewer, can be undone, and is still there after a restart.
MOVE, FIRST, HIDE, DELETE, FOCUS, SHOW, UNDO = 8, 16, 32, 64, 128, 256, 512
with tempfile.TemporaryDirectory() as d:
    p = start(d)
    c = Client(d)
    hosts = [f"h{i}.acme.test" for i in range(3)]
    assert c.call(1, frame(1, 1, [(2, "domain", "acme.test", "CONTAINS", "subdomain", h, OBSERVED) for h in hosts] + [host(i) for i in range(3)]))[0] == 0x81
    ids = {n["value"]: int(n["id"], 16) for n in c.ask("nodes")["nodes"]}
    a, b, ip = ids[hosts[0]], ids[hosts[1]], ids["10.0.0.0"]
    where = lambda n: (lambda s: (s["x"], s["y"]))(scene(c, picked=n))
    near = lambda p, q: abs(p[0] - q[0]) + abs(p[1] - q[1]) < 0.01
    def comes(n, to):
        until = time.time() + 10
        while not near(where(n), to) and time.time() < until: time.sleep(0.02)
        return near(where(n), to)
    assert scene(c)["nodes"] == 7
    a0, b0, ip0 = where(a), where(b), where(ip)
    for i, to in enumerate([(5, 5), (20, -10), (40, 30)]):  # a drag, in steps
        scene(c, flags=MOVE | (0 if i else FIRST), picked=a, px=to[0], py=to[1])
    assert comes(a, (40, 30)) and near(where(b), b0)
    assert near(where(ip), (40 + ip0[0] - a0[0], 30 + ip0[1] - a0[1])), "its address comes along"
    scene(c, flags=UNDO)
    assert comes(a, a0), "the whole drag is one step"
    scene(c, flags=MOVE | FIRST, picked=a, px=40, py=30)
    soon(c, dict(nodes=5, hidden=2, picked=0), flags=HIDE, picked=b)
    soon(c, dict(nodes=3, focus=1), flags=FOCUS, picked=a)  # the node, its address and its domain
    soon(c, dict(nodes=7), flags=SHOW)
    soon(c, dict(nodes=5), flags=HIDE, picked=b)
    soon(c, dict(nodes=3, hidden=2), flags=DELETE, picked=ids[hosts[2]])
    assert scene(c, flags=HIDE, picked=12345)["nodes"] == 3  # nobody
    p.send_signal(signal.SIGTERM)
    assert p.wait(20) == 0
    p = start(d)
    c = Client(d)
    assert scene(c)["nodes"] == 3 and near(where(a), (40, 30))
    assert c.call(1, frame(1, 2, [host(2), (2, "subdomain", hosts[0], "RESOLVES_TO", "ip", "10.9.9.9", OBSERVED)]))[0] == 0x81
    until = time.time() + 5
    while scene(c)["nodes"] != 4:  # what is found anew at a deleted node stays away, the rest comes
        assert time.time() < until, scene(c)["nodes"]
        time.sleep(0.05)
    assert near(where(a), (40, 30))
    soon(c, dict(nodes=6, hidden=0), flags=SHOW)  # what was deleted stays away
    p.send_signal(signal.SIGTERM)
    p.wait(20)

with tempfile.TemporaryDirectory() as d:
    p = start(d)
    c = Client(d)
    assert c.call(1, frame(1, 1, [host(0), (2, "domain", "a.test", "BELONGS_TO", "organization", "Acme", HYPOTHESIS)]))[0] == 0x81
    assert c.call(1, frame(1, 2, [(1, "nonsense", "x", "", "", "", 0)]))[0] == 0xFE  # refused, and the connection goes on
    assert c.call(1, b"garbage!")[0] == 0xFE
    assert c.ask("stats")["edges"] == 2
    assert [e["to_value"] for e in c.ask("edges", "state", "unverified")["edges"]] == ["Acme"]
    assert c.ask("nodes", "tpye", "ip")[0] == 0xFE
    assert c.call(5, b"ip\t10.0.0.0\t999\n")[0] == 0xFE and c.call(5, b"nonsense")[0] == 0xFE
    assert c.call(3, ask(find="x" * 65))[0] == 0xFE
    assert c.call(9, b"")[0] == 0xFE
    assert oct(os.stat(d).st_mode)[-3:] == "700" and oct(os.stat(d + "/sock").st_mode)[-3:] == "600"

    # Four producers at once. The engine dies in the middle; every frame that it acknowledged must be there afterwards.
    acked = [0] * 4

    def produce(k):
        try:
            c = Client(d)
            for seq in range(1, 100000):
                assert c.call(1, frame(100 + k, seq, [host(1 + k + 4 * seq)]))[0] == 0x81
                acked[k] = seq
        except (OSError, AssertionError):
            pass

    ts = [threading.Thread(target=produce, args=(k,)) for k in range(4)]
    [t.start() for t in ts]
    time.sleep(0.7)
    p.send_signal(signal.SIGKILL)
    p.wait()
    [t.join() for t in ts]
    assert min(acked) > 10, acked
    p = start(d)
    c = Client(d)
    for k in range(4):
        for seq in {1, acked[k] // 2, acked[k]}:
            assert c.ask("node", "value", f"h{1 + k + 4 * seq}.acme.test")["edges"], (k, seq)
    n = c.ask("stats")["edges"]
    assert 2 + sum(acked) <= n <= 2 + sum(acked) + 4, (n, acked)  # at most one each that was written, not yet acknowledged
    assert c.call(1, frame(100, acked[0], [host(1 + 4 * acked[0])]))[0] == 0x81  # it sends the last again
    assert c.ask("stats")["edges"] == n

    # A normal end writes a snapshot; the next start needs nothing else.
    p.send_signal(signal.SIGTERM)
    assert p.wait(20) == 0 and os.path.exists(d + "/snapshot") and not os.path.exists(d + "/sock")
    p = start(d)
    out = subprocess.run([EXE, "query", d, "search", "text=ACME", "limit=3"], capture_output=True, text=True, check=True).stdout
    assert len(json.loads(out)["nodes"]) == 3 and Client(d).ask("stats")["edges"] == n
    assert subprocess.run([EXE, "serve", d], capture_output=True).returncode == 1  # one engine per directory
    p.send_signal(signal.SIGTERM)
    p.wait(20)
# Search, the filters, what osm says about nodes, and what the user wants tested.
WORK, FINDINGS, ALIVE, SCOPED, NEWS, TEST, NEXT, NOTHING = (1 << k for k in range(11, 19))
with tempfile.TemporaryDirectory() as d:
    p = start(d)
    c = Client(d)
    hosts = [f"h{i}.acme.test" for i in range(4)]
    assert c.call(1, frame(1, 1, [(2, "domain", "acme.test", "CONTAINS", "subdomain", h, OBSERVED) for h in hosts] + [host(i) for i in range(4)]))[0] == 0x81
    ids = {n["value"]: int(n["id"], 16) for n in c.ask("nodes")["nodes"]}
    assert scene(c)["nodes"] == 9
    s = scene(c, find="H1.ACME")
    assert (s["found"], s["nodes"]) == (1, 9) and s["reach"] > 0, s
    assert scene(c, find="nobody")["found"] == 0 and scene(c)["found"] == 0
    met = {scene(c, flags=NEXT, find="acme", picked=0)["picked"]}
    for _ in range(5):
        met.add(scene(c, flags=NEXT, find="acme", picked=s["picked"])["picked"])
        s = scene(c, flags=NEXT, find="acme", picked=s["picked"])
    assert len(met - {0}) == 5, "each match in turn"

    soon(c, dict(nodes=9, how=ALIVE | NOTHING), flags=ALIVE)  # a filter that leaves nothing hides nothing
    soon(c, dict(how=0), flags=ALIVE)
    say = lambda *l: c.call(5, "".join(f"{t}\t{v}\t{b}\n" for t, v, b in l).encode())[0]
    assert say(("subdomain", hosts[0], str(1 | 2 | 8 | 64) + "\tCloudflare\tnginx/1.18, PHP\tLinux (Ubuntu)"), ("subdomain", hosts[1], 2 | 64 | 128 | 256), ("subdomain", hosts[2], 4), ("subdomain", "nobody.test", 1)) == 0x81
    soon(c, dict(fresh=1, missing=1, spots=9 + 2))
    soon(c, dict(nodes=3, hidden=6, how=ALIVE), flags=ALIVE)  # the host, its address and its domain
    soon(c, dict(nodes=5, how=SCOPED), flags=SCOPED)  # another filter takes its place
    soon(c, dict(nodes=3), flags=NEWS)
    soon(c, dict(how=0), flags=NEWS | WORK)
    scene(c, flags=SHOW)
    assert c.call(1, frame(1, 2, [(2, "subdomain", hosts[3], "AFFECTED_BY", "security_finding", "IDOR", OBSERVED)]))[0] == 0x81
    until = time.time() + 5
    while scene(c)["nodes"] != 10:
        assert time.time() < until
        time.sleep(0.05)
    soon(c, dict(nodes=3), flags=FINDINGS)  # the finding, and the way to it
    soon(c, dict(nodes=10), flags=SHOW)

    assert scene(c, picked=ids[hosts[0]], flags=TEST)["can"] == 0, "nobody listens"
    assert c.call(6, b"") == (0x82, b""), "so it was not kept"
    s = scene(c, picked=ids[hosts[0]])
    assert s["can"] & TEST and s["can"] >> 30 == 0 and b"new, live, looked at, not tested" in s["raw"], s
    assert b"Linux (Ubuntu), behind Cloudflare, runs nginx/1.18, PHP" in s["raw"], "in the box"
    assert hosts[0].encode() + b"\tCloudflare\tLinux (Ubuntu)" in scene(c, find=hosts[0])["raw"], "and beside its name"
    s = scene(c, picked=ids[hosts[2]])
    assert s["can"] == 7 << 25 and b"not in the scope, untouched" in s["raw"], "only what sends the target nothing"
    scene(c, picked=ids[hosts[0]], flags=TEST)
    assert c.call(6, b"") == (0x82, b"test\tsubdomain\t" + hosts[0].encode()) and c.call(6, b"") == (0x82, b""), "once"

    # What answers nothing has a ring, also if it never did; it goes once it answers.
    rings = scene(c)["spots"] - 10
    assert say(("subdomain", hosts[3], 256)) == 0x81
    s = soon(c, dict(spots=10 + rings + 1), picked=ids[hosts[3]])
    assert b"not responding" in s["raw"], s
    assert say(("subdomain", hosts[3], 1)) == 0x81
    soon(c, dict(spots=10 + rings))

    # A viewer of one node sees that and what is around it, whatever is hidden; the others see all.
    one = ids[hosts[3]]
    s = soon(c, dict(nodes=4, focus=1), only=one)  # the host, its address, its finding and its domain
    assert scene(c)["nodes"] == 10 and scene(c)["focus"] == 0
    assert scene(c, only=one, flags=4, version=s["version"])["same"] == 1
    soon(c, dict(nodes=7), flags=HIDE, picked=one)
    soon(c, dict(nodes=4), only=one)
    assert c.call(1, frame(1, 3, [(2, "subdomain", hosts[3], "CONTAINS", "url", "https://h3.acme.test/api", OBSERVED)]))[0] == 0x81
    until = time.time() + 5
    while scene(c, only=one)["nodes"] != 5:
        assert time.time() < until
        time.sleep(0.05)
    assert scene(c, only=12345)["focus"] == 0, "nobody: all is shown"
    for i in range(40):
        scene(c, only=1000 + i) # no more than some at a time
    p.send_signal(signal.SIGTERM)
    p.wait(20)

# The made-up graph is only in memory, takes new events, and ends with whoever started it, also while it is made.
with tempfile.TemporaryDirectory() as d:
    p = subprocess.Popen([EXE, "test", d, "3000", "-"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    assert "sock" in p.stdout.readline()
    c = Client(d)
    assert scene(c)["nodes"] == 3000 and c.ask("stats")["edges"] >= 15000
    assert c.call(1, frame(5, 1, [host(0)]))[0] == 0x81
    p.stdin.close()
    assert p.wait(20) == 0 and os.path.getsize(d + "/log") == 0 and not os.path.exists(d + "/snapshot")
    p = subprocess.Popen([EXE, "test", d, "10000000", "-"], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)
    time.sleep(0.3)
    p.stdin.close()
    assert p.wait(10) == 0
print("ok,", sum(acked), "durable frames before the kill")
