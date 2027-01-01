# HackerOne as an MCP server on stdin/stdout, standard library only. osm starts it when the model loads "hackerone".
# It only reads: public data from HackerOne's GraphQL and, with HACKERONE_API_USERNAME and HACKERONE_API_TOKEN set, what the
# user's account sees through the Hacker API (GET only).
#
# From https://github.com/elementalsouls/Claude-BugHunter (commit d18d464: mcp/hackerone/server.py, and the query parts of
# skills/offensive-osint/scripts/h1_reference.py). Changed for osm: one file; osm's own User-Agent instead of a browser's;
# no redirects; program names are checked; get_report takes only an id; short descriptions and answers,
# long ones in parts.
#
# MIT License
#
# Copyright (c) 2026 Sachin Sharma
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

import base64
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

GRAPHQL_URL = "https://hackerone.com/graphql"
HEADERS = {"Content-Type": "application/json", "User-Agent": "osm"}
REPORT_FIELDS = """... on HacktivityDocument {
  id
  severity_rating
  total_awarded_amount
  currency
  cwe
  cve_ids
  votes
  team { handle name }
  reporter { username }
  report { _id title url }
}"""


def _escape(s):
    return s.replace("\\", "\\\\").replace('"', '\\"')


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """urllib would send the Authorization header on to whatever host a redirect names."""

    def redirect_request(self, *args):
        return None


urllib.request.install_opener(urllib.request.build_opener(_NoRedirect))

PROTOCOL_VERSION = "2025-06-18"
SUPPORTED_PROTOCOLS = {"2025-06-18", "2025-03-26", "2024-11-05"}
SERVER_INFO = {"name": "hackerone", "version": "1.0.0"}
HACKER_API = "https://api.hackerone.com/v1/hackers"
TIMEOUT = 25
MAX_LIMIT = 50
PART = 7500  # characters of one answer
SEVERITIES = ["none", "low", "medium", "high", "critical"]


class ToolError(Exception):
    """A failure the caller should see as a tool result, not a protocol error."""


class InvalidParams(Exception):
    """Bad params for an existing method (JSON-RPC -32602), e.g. an unknown tool name."""


# ─── HTTP ────────────────────────────────────────────────────────────────────

def _graphql(query):
    req = urllib.request.Request(GRAPHQL_URL, data=json.dumps({"query": query}).encode(),
                                 headers=HEADERS, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        raise ToolError(f"HackerOne GraphQL returned HTTP {e.code}")
    except (urllib.error.URLError, TimeoutError, ValueError) as e:
        raise ToolError(f"HackerOne GraphQL request failed: {e}")
    if data.get("errors"):
        raise ToolError("HackerOne GraphQL error: " + "; ".join(
            str(err.get("message")) for err in data["errors"]))
    return data.get("data") or {}


def _report_json(rid):
    """GET the public, keyless legacy report resource. Returns the parsed dict."""
    req = urllib.request.Request(f"https://hackerone.com/reports/{int(rid)}.json",
                                 headers=HEADERS, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            return json.loads(resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            raise ToolError("report not found or not disclosed")
        raise ToolError(f"HackerOne returned HTTP {e.code}")
    except (urllib.error.URLError, TimeoutError, ValueError) as e:
        raise ToolError(f"HackerOne report fetch failed: {e}")


def _credentials():
    user = os.environ.get("HACKERONE_API_USERNAME", "").strip()
    token = os.environ.get("HACKERONE_API_TOKEN", "").strip()
    return (user, token) if user and token else None


def _hacker_api(path, params=None):
    creds = _credentials()
    if not creds:
        raise ToolError("Set HACKERONE_API_USERNAME and HACKERONE_API_TOKEN to use the logged-in tools.")
    url = HACKER_API + path + ("?" + urllib.parse.urlencode(params) if params else "")
    auth = base64.b64encode(f"{creds[0]}:{creds[1]}".encode()).decode()
    req = urllib.request.Request(url, headers={"Authorization": "Basic " + auth,
                                               "Accept": "application/json", "User-Agent": "osm"})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            return json.loads(resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        if e.code in (401, 403):
            raise ToolError(f"HackerOne Hacker API refused the credentials (HTTP {e.code}).")
        if e.code == 404:
            raise ToolError("Not found, or not visible to this account.")
        raise ToolError(f"HackerOne Hacker API returned HTTP {e.code}")
    except (urllib.error.URLError, TimeoutError, ValueError) as e:
        raise ToolError(f"HackerOne Hacker API request failed: {e}")


_MAX_PAGES = 50  # hard cap: at page[size]=100 this is 5000 records, well past any `limit`


def _hacker_pages(path, limit):
    """Follow the Hacker API's `links.next` until `limit` records are collected.

    Bounded two ways so a misbehaving/MITM'd upstream cannot hang the server:
    a hard page cap, and a stop as soon as a page yields zero new records (an
    empty `data` with a non-null `next` would otherwise loop forever).
    """
    out, url_path, params = [], path, {"page[size]": 100}
    for _ in range(_MAX_PAGES):
        if not (url_path and len(out) < limit):
            break
        page = _hacker_api(url_path, params)
        rows = page.get("data") or []
        if not rows:
            break
        out.extend(rows)
        nxt = (page.get("links") or {}).get("next")
        if not nxt:
            break
        parsed = urllib.parse.urlparse(nxt)
        url_path = parsed.path.replace("/v1/hackers", "", 1)
        params = dict(urllib.parse.parse_qsl(parsed.query))
    return out[:limit]


# ─── Public tools ────────────────────────────────────────────────────────────

def _limit(args, default=10, cap=MAX_LIMIT):
    try:
        n = int(args.get("limit", default))
    except (TypeError, ValueError):
        raise ToolError("limit must be a whole number")
    return max(1, min(n, cap))


def _handle(args):
    handle = str(args.get("program") or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*", handle):
        raise ToolError("program must be a HackerOne handle, e.g. 'gitlab' of hackerone.com/gitlab")
    return handle


def search_disclosed_reports(args):
    query = str(args.get("query") or "").strip()
    program = _handle(args) if args.get("program") else ""
    if not query and not program:
        raise ToolError("Give a query, a program, or both.")
    terms = [f"({query})"] if query else []
    if program:
        terms.append(f"team_handle:{program}")
    sort = args.get("sort", "relevance")
    sort_str = {"votes": ', sort: {field: "votes", direction: DESC}',
                "bounty": ', sort: {field: "total_awarded_amount", direction: DESC}'}.get(sort, "")
    severity = {s.lower() for s in (args.get("severity") or [])}
    limit = _limit(args)

    gql = (f'{{ search(index: CompleteHacktivityReportIndex, query_string: "{_escape(" AND ".join(terms))}", '
           f'first: {MAX_LIMIT}{sort_str}) {{ total_count nodes {{ {REPORT_FIELDS} }} }} }}')
    search = _graphql(gql).get("search") or {}

    reports = []
    for node in search.get("nodes") or []:
        report = node.get("report") or {}
        if not report:
            continue
        rating = (node.get("severity_rating") or "none").lower()
        if severity and rating not in severity:
            continue
        reports.append({
            "id": report.get("_id"),
            "title": report.get("title"),
            "program": (node.get("team") or {}).get("handle"),
            "severity": rating,
            "cwe": node.get("cwe"),
            "cve_ids": node.get("cve_ids") or [],
            "bounty": node.get("total_awarded_amount"),
            "currency": (node.get("currency") or "usd").upper() if node.get("total_awarded_amount") else None,
            "votes": node.get("votes") or 0,
            "reporter": (node.get("reporter") or {}).get("username"),
        })
        if len(reports) >= limit:
            break
    return {"total_matches": search.get("total_count"), "returned": len(reports), "reports": reports}


def get_program(args):
    handle = _handle(args)
    team = _graphql(f'{{ team(handle: "{_escape(handle)}") {{ handle name url state offers_bounties '
                    f'currency base_bounty resolved_report_count average_bounty_lower_amount '
                    f'average_bounty_upper_amount launched_at }} }}').get("team")
    if not team:
        raise ToolError(f"No public program '{handle}'. Private programs need the logged-in tools.")
    return {
        "program": team.get("handle"), "name": team.get("name"), "url": team.get("url"),
        "state": team.get("state"), "offers_bounties": team.get("offers_bounties"),
        "currency": (team.get("currency") or "usd").upper(), "base_bounty": team.get("base_bounty"),
        "average_bounty_range": f'{team.get("average_bounty_lower_amount")} to {team.get("average_bounty_upper_amount")}',
        "resolved_reports": team.get("resolved_report_count"),
        "launched_at": (team.get("launched_at") or "")[:10],
    }


def _scopes(assets):
    """A line for each asset. What is excluded comes first: osm cuts long answers."""
    def line(s):
        about = [s.get("asset_type") or "", f"max {s['max_severity']}" if s.get("max_severity") else "",
                 "" if s.get("eligible_for_bounty") or not s.get("eligible_for_submission") else "no bounty"]
        text = f"- {s.get('asset_identifier')} ({', '.join(a for a in about if a)}) {s.get('instruction') or ''}"
        return " ".join(text.split())
    return {"out_of_scope": [line(s) for s in assets if not s.get("eligible_for_submission")],
            "in_scope": [line(s) for s in assets if s.get("eligible_for_submission")]}


def get_program_scope(args):
    handle = _handle(args)
    include_policy = bool(args.get("include_policy", True))
    # Page through every structured scope. Requesting first:100 once dropped the
    # tail for any program with >100 assets, and the dropped entries were often
    # out-of-scope deny rules — a missing deny rule leaves an excluded host
    # testable (#304). Follow pageInfo.endCursor to completion.
    nodes, cursor, meta, seen, truncated = [], None, {}, set(), False
    for _ in range(50):                       # cap: 50 * 100 = 5000 assets
        after = f', after: "{_escape(cursor)}"' if cursor else ""
        team = _graphql(
            f'{{ team(handle: "{_escape(handle)}") {{ handle name {"policy" if include_policy else ""} '
            f'structured_scopes(first: 100, archived: false{after}) {{ total_count '
            f'pageInfo {{ hasNextPage endCursor }} nodes {{ asset_type asset_identifier '
            f'eligible_for_bounty eligible_for_submission max_severity instruction }} }} }} }}').get("team")
        if not team:
            raise ToolError(f"No public program '{handle}'. Private programs need the logged-in tools.")
        meta = team
        sc = team.get("structured_scopes") or {}
        before = len(nodes)
        for node in sc.get("nodes") or []:
            ident = node.get("asset_identifier")
            key = (node.get("asset_type"), ident)
            if ident and key in seen:         # a retried cursor must not inflate the count
                continue
            if ident:
                seen.add(key)
            nodes.append(node)
        page = sc.get("pageInfo") or {}
        cursor = page.get("endCursor")
        if not page.get("hasNextPage") or not cursor:
            break
        if len(nodes) == before:              # cursor made no progress: stop, flag it
            truncated = True
            break
    else:
        truncated = True                      # hit the 50-page cap with more pages pending
    total = ((meta.get("structured_scopes") or {}).get("total_count"))
    if isinstance(total, int) and not isinstance(total, bool) and len(nodes) < total:
        truncated = True
    result = {
        "program": meta.get("handle"), "name": meta.get("name"),
        "scope_total": total,
        "warning": f"only {len(nodes)} of them could be read: the rest may hold more exclusions" if truncated else None,
        **_scopes(nodes),
    }
    if include_policy:
        result["policy"] = meta.get("policy")
    return result


# ─── Logged-in tools ─────────────────────────────────────────────────────────

def list_my_programs(args):
    limit = _limit(args, 100, 500)
    programs = []
    for item in _hacker_pages("/programs", limit):
        a = item.get("attributes") or {}
        programs.append({"program": a.get("handle"), "name": a.get("name"), "state": a.get("state"),
                         "offers_bounties": a.get("offers_bounties"),
                         "submission_state": a.get("submission_state"),
                         "started_accepting_at": a.get("started_accepting_at")})
    return {"returned": len(programs), "programs": programs}


def get_my_program(args):
    handle = _handle(args)
    item = _hacker_api(f"/programs/{urllib.parse.quote(handle, safe='')}")
    a = item.get("attributes") or {}
    scopes = [s.get("attributes") or {} for s in
              ((item.get("relationships") or {}).get("structured_scopes") or {}).get("data") or []]
    return {
        "program": a.get("handle"), "name": a.get("name"), "state": a.get("state"),
        "offers_bounties": a.get("offers_bounties"), "submission_state": a.get("submission_state"),
        **_scopes(scopes),
        "policy": a.get("policy"),
    }


def list_my_reports(args):
    program = str(args.get("program") or "").strip().lower()
    limit = _limit(args, 50, 500)
    reports = []
    for item in _hacker_pages("/me/reports", 1000 if program else limit):
        a = item.get("attributes") or {}
        prog = (((item.get("relationships") or {}).get("program") or {}).get("data") or {})
        handle = (prog.get("attributes") or {}).get("handle")
        if program and (handle or "").lower() != program:
            continue
        reports.append({"id": item.get("id"), "title": a.get("title"), "state": a.get("state"),
                        "program": handle,
                        "created_at": a.get("created_at"), "disclosed_at": a.get("disclosed_at")})
        if len(reports) >= limit:
            break
    return {"returned": len(reports), "reports": reports}


def get_report(args):
    """Fetch a disclosed report's write-up body + public-metadata whitelist (keyless)."""
    s = str(args.get("id") or "").strip()
    # isascii guard: str.isdigit() is True for unicode superscripts/other-script digits
    # that int() would reject or silently reparse to a different number.
    if not (s.isascii() and s.isdigit()):
        raise ToolError("report id must be numeric")

    d = _report_json(int(s))
    body = d.get("vulnerability_information") or ""
    out = {
        "id": d.get("id"),
        "url": d.get("url"),
        "title": d.get("title"),
        "severity": d.get("severity_rating"),
        "substate": d.get("substate"),
        "is_published": d.get("is_published"),
        "disclosed_at": d.get("disclosed_at"),
        "bounty": d.get("formatted_bounty") if d.get("has_bounty?") else None,
    }
    if not body:
        out["note"] = "its text is not public"
    out["body"] = body
    return out


# ─── Tool table ──────────────────────────────────────────────────────────────

_PROGRAM = {"type": "string", "description": "handle, e.g. gitlab"}
_RO = {"readOnlyHint": True, "openWorldHint": True}


def _tool(fn, description, required=(), **properties):
    properties["part"] = {"type": "integer", "description": "of a long answer, from 1"}
    return ({"name": fn.__name__, "description": description, "annotations": _RO,
             "inputSchema": {"type": "object", "properties": properties, "required": list(required)}}, fn)


PUBLIC_TOOLS = [
    _tool(search_disclosed_reports, "Search HackerOne's disclosed reports: for duplicates in a program, or for how others "
          "found a kind of bug. AND and OR work in query.",
          query={"type": "string", "description": "only the kind of bug, e.g. ssrf: no details of one that isn't reported"}, program=_PROGRAM,
          severity={"type": "array", "items": {"type": "string", "enum": SEVERITIES}},
          sort={"type": "string", "enum": ["relevance", "votes", "bounty"]},
          limit={"type": "integer", "description": "default 10, at most 50"}),
    _tool(get_program, "A public program's bounties, number of resolved reports and state.", ["program"], program=_PROGRAM),
    _tool(get_program_scope, "A public program's rules: its policy, and what is in and out of its scope.", ["program"],
          program=_PROGRAM, include_policy={"type": "boolean", "description": "default true"}),
    _tool(get_report, "One disclosed report, whole.", ["id"],
          id={"type": "integer", "description": "the number in its address or from a search"}),
]

AUTH_TOOLS = [
    _tool(list_my_programs, "The programs the user's account sees, private ones too.", limit={"type": "integer"}),
    _tool(get_my_program, "get_program_scope as the user's account sees it: for private programs.", ["program"], program=_PROGRAM),
    _tool(list_my_reports, "The user's own reports and their state: was this reported already?", program=_PROGRAM,
          limit={"type": "integer"}),
]


def _tools():
    return PUBLIC_TOOLS + (AUTH_TOOLS if _credentials() else [])


def _text(result):
    """A line for each field and record, without empty ones: a model pays for every character."""
    lines = []
    for key, value in result.items():
        if isinstance(value, list):
            lines.append(f"{key}:" + ("" if value else " none"))
            lines += [r if isinstance(r, str) else
                      json.dumps({k: v for k, v in r.items() if v not in (None, "", [])}, ensure_ascii=False) for r in value]
        elif value not in (None, ""):
            lines.append(f"{key}: {value}")
    return "\n".join(lines)


_last = (None, "")  # the latest answer, whole: its other parts need no new request


def _part(fn, args):
    global _last
    try:
        n = int(args.pop("part", 1))
    except (TypeError, ValueError):
        raise ToolError("part must be a whole number")
    asked = (fn.__name__, json.dumps(args, sort_keys=True))
    if n == 1 or _last[0] != asked:
        _last = (asked, _text(fn(args)))
    text = _last[1]
    parts = max(1, -(-len(text) // PART))
    if not 1 <= n <= parts:
        raise ToolError(f"there are {parts} parts")
    more = f"; part={n + 1} has the next" if n < parts else ""
    return text[(n - 1) * PART:n * PART] + (f"\n[part {n} of {parts}{more}]" if parts > 1 else "")


# ─── JSON-RPC over stdio ─────────────────────────────────────────────────────

def _send(message):
    sys.stdout.write(json.dumps(message, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def _handle_request(msg):
    method, params = msg.get("method"), msg.get("params") or {}
    if method == "initialize":
        asked = params.get("protocolVersion")
        # Echo the client's version only if we actually speak it; else offer ours.
        version = asked if asked in SUPPORTED_PROTOCOLS else PROTOCOL_VERSION
        return {"protocolVersion": version,
                "capabilities": {"tools": {}}, "serverInfo": SERVER_INFO}
    if method == "ping":
        return {}
    if method == "tools/list":
        return {"tools": [spec for spec, _ in _tools()]}
    if method == "tools/call":
        name, args = params.get("name"), params.get("arguments") or {}
        fn = next((f for spec, f in _tools() if spec["name"] == name), None)
        if fn is None:
            raise InvalidParams(f"Unknown tool: {name}")
        try:
            return {"content": [{"type": "text", "text": _part(fn, args)}],
                    "isError": False}
        except ToolError as e:
            return {"content": [{"type": "text", "text": str(e)}], "isError": True}
    raise LookupError(f"Method not found: {method}")


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stdin.reconfigure(encoding="utf-8")
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            _send({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
            continue
        if not isinstance(msg, dict):
            continue  # a bare JSON scalar/array is not a valid request object; ignore it
        if "id" not in msg:
            continue  # notification (e.g. notifications/initialized): no reply
        try:
            _send({"jsonrpc": "2.0", "id": msg["id"], "result": _handle_request(msg)})
        except InvalidParams as e:
            _send({"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32602, "message": str(e)}})
        except LookupError as e:
            _send({"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32601, "message": str(e)}})
        except Exception as e:  # never let one bad call kill the server
            _send({"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32603, "message": str(e)}})


if __name__ == "__main__":
    main()
