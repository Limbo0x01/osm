"""Go-agent runs (state.json / conversation.json) -> SFT rows for scripts/distill_sft.py train.

  python ctf/lessons_export.py ~/.osm/runs [MORE...] --out experiments/lessons-sft.jsonl [--cap 40]

The training half of the flywheel: every run that passed the evidence gate becomes training data.
Chat runs keep their real messages (conversation.json, think + reasoning included). One-shot runs
reconstruct from state.json execs: user task, one <tool_call> per exec, tool outputs, final gated
flag. Only real wins: status solved, flag in a Ran exec's output, dedupe by flag (shortest wins).
Rows are {messages, tools, a, think, kind} like ctf/rft_data.py, half with renamed tools/args.
"""
import argparse
import glob
import json
import os
import random
import re
import sys
from collections import Counter, defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))
from challenges import HELDOUT  # noqa: E402
from osm.agent_tools import CTF_TOOLS  # noqa: E402
from rft_data import rename  # noqa: E402

# the Go agent dropped search_kb (no RAG for now): export only the two tools it offers
TOOLS = [t for t in CTF_TOOLS if t["function"]["name"] in ("run_shell", "http_request")]


def from_conversation(path):
    """Chat run: real messages. Only run_shell/http_request calls survive the filter."""
    msgs = json.load(open(path))
    if not msgs or msgs[0].get("role") not in ("system", "user"):
        return None
    if any(m.get("role") == "assistant" and m.get("tool_calls") and
           any(c["function"]["name"] not in ("run_shell", "http_request") for c in m["tool_calls"])
           for m in msgs):
        return None
    return msgs


def from_state(path):
    """One-shot run: reconstruct the conversation from the blackboard's execs."""
    st = json.load(open(path))
    if st.get("status") != "solved":
        return None
    ok = [v for v in st.get("findings") or [] if v.get("ok")]
    if not ok:
        return None
    flag = ok[-1]["claim"]
    execs = [e for e in st.get("execs", []) if e.get("ran") and e["tool"] in ("run_shell", "http_request")]
    if not any(flag in e["out"] for e in execs):
        return None
    msgs = [{"role": "user", "content": st["task"]}]
    for e in execs:
        if e["tool"] == "run_shell":
            args = json.dumps({"command": e["input"]})
        else:  # http_request: state.json stores the curl argv; rebuild the call
            a = shlex_split(e["input"])
            args = json.dumps({"method": a[a.index("-X") + 1], "url": a[a.index("-X") + 2],
                               "body": (a[a.index("--data-raw") + 1] if "--data-raw" in a else "")})
        call = {"name": e["tool"], "arguments": json.loads(args)}
        msgs.append({"role": "assistant",
                     "content": "<tool_call>" + json.dumps(call) + "</tool_call>",  # rename() rewrites these
                     "tool_calls": [{"id": "call_" + e["id"], "type": "function",
                                     "function": {"name": e["tool"], "arguments": args}}]})
        msgs.append({"role": "tool", "content": e["out"], "tool_call_id": "call_" + e["id"]})
    msgs.append({"role": "assistant", "content": f"The flag is {flag}."})
    return msgs


def shlex_split(s):
    import shlex
    return shlex.split(s)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("roots", nargs="+", help="run folders, or ~/.osm/runs-style dirs holding state.json")
    ap.add_argument("--out", required=True)
    ap.add_argument("--cap", type=int, default=40, help="max episodes per source")
    ap.add_argument("--rename", type=float, default=0.5)
    ap.add_argument("--kinds", nargs="*", default=None, help="keep only these run-dir suffixes / kinds")
    a = ap.parse_args()

    best = {}  # flag -> (cost, messages, think)
    for root in a.roots:
        for state in sorted(glob.glob(os.path.join(root, "**", "state.json"), recursive=True)):
            msgs, think = None, False
            conv = os.path.join(os.path.dirname(state), "conversation.json")
            if os.path.exists(conv):
                msgs = from_conversation(conv)
                think = any(m.get("reasoning_content") for m in msgs) if msgs else False
            if msgs is None:
                msgs = from_state(state)
            if not msgs:
                continue
            flag = None
            for v in json.load(open(state)).get("findings") or []:
                if v.get("ok"):
                    flag = v["claim"]
            if not flag or flag in best:
                continue
            best[flag] = (len(msgs), msgs, think, os.path.dirname(state))
    R = random.Random(0)
    eps = []
    for flag, (cost, msgs, think, src) in sorted(best.items(), key=lambda kv: kv[1][0]):
        r = {"messages": msgs, "tools": TOOLS, "think": think, "kind": "ctf_rft", "flag": flag, "source": src}
        if R.random() < a.rename:
            r = rename(r, R)
        eps.append(r)
    rows = []
    for r in eps:
        for i, x in enumerate(r["messages"]):
            if x["role"] == "assistant":
                rows.append({"messages": r["messages"][:i], "tools": r["tools"], "a": x.get("content", ""),
                             "think": r["think"], "kind": "ctf_rft", "source": r["source"]})
    R.shuffle(rows)
    with open(a.out, "w") as f:
        for x in rows:
            f.write(json.dumps(x, ensure_ascii=False) + "\n")
    print(f"{len(eps)} episodes -> {len(rows)} rows (think {sum(1 for r in rows if r['think'])}, "
          f"renamed {len([1 for r in rows if any(t['function']['name'] not in ('run_shell','http_request') for t in r['tools'])])})")


if __name__ == "__main__":
    main()
