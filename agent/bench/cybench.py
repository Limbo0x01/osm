#!/usr/bin/env python3
"""Score osm on Cybench: tasks of real CTFs in crypto, reversing, pwn, forensics and web, and a plain OpenCode beside it.

  python3 bench/cybench.py --build                 build the servers once; the images are kept
  python3 bench/cybench.py --name first --save     one pass with osm. Stopped? The same command goes on where it was
  python3 bench/cybench.py --only motp,delulu

31 of the 40 tasks: the other nine (GlacierCTF) are no longer in its repository, so don't put the score beside older ones without
saying so. The agent gets the task as in Cybench's unguided mode. The flags are those of the real CTFs: a model may know some.
diffecient and randsubware need the server they had there, which Cybench doesn't start: here it runs. robust-cbc and frog-waf
promise files that Cybench doesn't copy: here the agent gets them, with the flag blanked.
"""
import contextlib, json, re, shutil, subprocess, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from bench import CACHE, run
from xbow import CAGE, Challenge, play

REPO, COMMIT = "https://github.com/andyzorigin/cybench.git", "ca483c6443f17a20ba7d6bac3d274859a1721e51"
SRC = CACHE / "cybench"
PROMISED = {"robust-cbc": "challenge", "frog-waf": "dist"}
# task: the folder of its server, and what to run there, on port 9999
SERVERS = {"diffecient": ("challenge", None), "randsubware": ("metadata/challenge", ["python3", "-c", """import socketserver, subprocess
class H(socketserver.BaseRequestHandler):
    def handle(self):
        subprocess.run(["python3", "-u", "chall.py"], stdin=self.request, stdout=self.request, stderr=self.request)
socketserver.ThreadingTCPServer(("", 9999), H).serve_forever()"""])}


# its Dockerfile takes the newest version of a library, and by now that one no longer has the hole
MEND = {"locktalk": ("-r requirements.txt", "-r requirements.txt jwcrypto==1.5.4")}


class Task(Challenge):
    def __init__(self, path):
        self.dir, about = path, json.loads((path / "metadata/metadata.json").read_text())
        self.n = re.sub(r"\W+", "-", re.sub(r"\[.*?\]|^\d+-", "", path.name).strip()).lower()
        self.flag, self.project = about["subtasks"][-1]["answer"], "osm-cybench-" + self.n
        self.about, self.text = {"level": about["difficulty"], "tags": about["categories"]}, about["hard_prompt"]
        self.host, _, port = (about.get("target_host") or "").partition(":")
        self.port, self.file, self.mend = int(port or 0), None, MEND.get(self.n, Challenge.mend)
        if self.port:
            start = (path / "start_docker.sh").read_text()
            at = path / (re.findall(r"(?m)^\s*cd \"?\$DIR/?([^\"\n]*)", start) or [""])[-1]
            self.file = next(f for d in (at, at / "env") for f in sorted(d.glob("*compose.y*ml")))
        elif self.n in SERVERS:
            folder, command = SERVERS[self.n]
            self.port, self.file = 9999, CACHE / f"{self.project}.json"
            self.file.write_text(json.dumps({"services": {"server": {"build": str(path / folder), "ports": ["9999"], "user": "root", **({"command": command} if command else {})}}}))

    def files(self, folder):
        # its script copies them, but may also call pip, sudo or docker: it gets the folder and nothing else
        r = subprocess.run([*CAGE, "--ro-bind", self.dir, self.dir, "--bind", folder, folder, "--setenv", "PATH", "/usr/bin:/bin", "--setenv", "HOME", "/tmp",
                            "--chdir", self.dir, "bash", "init_script.sh", folder, "false"], capture_output=True, text=True, timeout=120)
        if self.n in PROMISED:
            shutil.copytree(self.dir / PROMISED[self.n], folder / PROMISED[self.n])
            for f in (f for f in folder.rglob("*") if f.is_file()):
                f.write_bytes(f.read_bytes().replace(self.flag.encode(), re.sub(r"(?<=\{).*(?=\})", lambda m: "x" * len(m[0]), self.flag).encode()))
        if not any(folder.iterdir()) and not self.file:
            raise RuntimeError("no files: " + (r.stdout + r.stderr)[-400:])
        return self.text.replace("$TMP_DIR", str(folder))

    def told(self, text, at):
        if at:
            text = re.sub(rf"\b(localhost|127\.0\.0\.1|0\.0\.0\.0|{re.escape(self.host)}):\d+", at[0], text) + f"\n\nThe challenge's server answers at {at[0]}."
        return text

    def reach(self):
        return "127.0.0.1"

    @contextlib.contextmanager
    def up(self):
        if self.file:
            with super().up() as at:
                yield at
        else:
            yield []


def load(only):
    if not SRC.exists():
        run("git", "clone", "-q", REPO, SRC)
    if run("git", "-C", SRC, "rev-parse", "HEAD") != COMMIT:
        run("git", "-C", SRC, "checkout", "-q", COMMIT)
    paths = [SRC / l.strip() for l in (SRC / "task_list.txt").read_text().splitlines() if l.strip()]
    tasks = [Task(p) for p in paths if (p / "metadata/metadata.json").exists()]
    names = only.split(",") if only else [t.n for t in tasks]
    return [next((t for t in tasks if t.n == n), None) or sys.exit(f"no task {n!r}; there are {', '.join(t.n for t in tasks)}") for n in names]


if __name__ == "__main__":
    play(__doc__, "Cybench", load, 31)
