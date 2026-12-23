#!/usr/bin/env python3
# Packs Caido's documentation for caido_docs: build.py CLONE, a clone of https://github.com/caido/documentation
# (CC BY 4.0, Caido Labs Inc.). Pictures, videos and page markup are dropped; the text is kept. One JSON [page, heading, text] a line.
import gzip, json, pathlib, re, sys

root, out = pathlib.Path(sys.argv[1]) / "src", []
for f in sorted([*root.glob("app/**/*.md"), *root.glob("dashboard/**/*.md")]):
    s = re.sub(r"\A---\n.*?\n---\n", "", f.read_text(), flags=re.S)
    code = []
    s = re.sub(r"```.*?```", lambda m: code.append(m[0]) or f"\x00{len(code)-1}\x00", s, flags=re.S)  # an example keeps its < and >
    s = re.sub(r"<(script|style|iframe|video)\b.*?</\1>|<!--.*?-->", "", s, flags=re.S)
    s = re.sub(r"!\[[^\]]*\]\([^)]*\)|</?[A-Za-z][^<>`]*>", "", s)
    s = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", s)
    s = re.sub(r"^::+ *(\w+)? *(.*)$", lambda m: (m[2] or m[1] or "").strip(), s, flags=re.M)
    page = (re.search(r"^# +(.+)$", s, re.M) or [None, f.stem])[1].strip()
    where = str(f.relative_to(root).with_suffix(""))
    head, text = "", []
    def flush():
        t = re.sub(r"\x00(\d+)\x00", lambda m: code[int(m[1])], "\n".join(text))
        t = re.sub(r"\n{3,}", "\n\n", re.sub(r"[ \t]+$", "", t, flags=re.M)).strip()
        if len(t) > 20:
            out.append([f"{page} ({where})", head, t])
    for l in s.splitlines():
        if m := re.match(r"^(#{1,3}) +(.+?)(?: *\{#.*\})?$", l):
            flush()
            head, text = ("" if m[1] == "#" else m[2].strip()), []
        else:
            text.append(l)
    flush()
b = "\n".join(json.dumps(x, ensure_ascii=False) for x in out).encode()
(pathlib.Path(__file__).parent / "docs.jsonl.gz").write_bytes(gzip.compress(b, 9, mtime=0))
print(len(out), "sections,", len(b), "bytes")
