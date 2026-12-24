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


with tempfile.TemporaryDirectory() as d:
    p = start(d)
    c = Client(d)
    assert c.call(1, frame(1, 1, [host(0), (2, "domain", "a.test", "BELONGS_TO", "organization", "Acme", HYPOTHESIS)]))[0] == 0x81
    assert c.call(1, frame(1, 2, [(1, "nonsense", "x", "", "", "", 0)]))[0] == 0xFE  # refused, and the connection goes on
    assert c.call(1, b"garbage!")[0] == 0xFE
    assert c.ask("stats")["edges"] == 2
    assert [e["to_value"] for e in c.ask("edges", "state", "unverified")["edges"]] == ["Acme"]
    assert c.ask("nodes", "tpye", "ip")[0] == 0xFE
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
print("ok,", sum(acked), "durable frames before the kill")
