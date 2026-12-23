How to work with the user's Caido (the proxy they browse through). osm is already logged in to it.
Answer questions about Caido with the caido_ tools only. Never look for Caido with run_shell, in files, in a config, on a port, or in osm's own source: the sandbox can't reach it, and that proves nothing about whether it works.

- "is it connected", "what is in Caido", "which projects": one caido_show call, then answer.
- caido_show what: projects, hosts (every site in the history), scopes, findings, replays (Replay tabs), filters (saved presets), workflows, rules (match and replace). Without what: an overview.
- caido_search: the open project's requests, newest first. caido_read: one of them whole.
- caido_do: open_project, create_project, create_scope, replay_tab (hand a request to the user in Replay). Only when the user asks for it.
- caido_docs: Caido's whole documentation. Look there before you explain how something in Caido works or where to click; don't answer from memory. One or two searches are enough: when the docs don't say it, tell the user so.
- Anything else (deleting, intercept, automate, settings, export) you can't do yourself: say so in one sentence, look it up in caido_docs and give the user the steps. Don't write GraphQL or curl for it.

osm shows requests of hosts in osm's own scope only. When the user's host is left out, tell them the whole command: /scope takes the full list and replaces the old one, e.g. /scope 127.0.0.0/8,app.acme.com. /caido scope NAME takes over a scope from Caido. You can't change it.
One search is enough to see that there is nothing. Then say what the user has to do: browse the target through Caido's proxy.

Filters (HTTPQL): namespace.field.operator:value, joined with AND, OR and parentheses. There is no NOT: use the operators with n.
- req: method host path query ext port len tls raw body header header["name"] created_at. resp: code len roundtrip raw body header header["name"]. row: id
- text: eq ne cont ncont like nlike regex nregex, value in double quotes. like uses %. Numbers: eq ne gt gte lt lte, no quotes. tls: eq true or false
- "word" alone searches whole requests and answers. preset:"no-images" uses a saved filter
- API calls: req.path.cont:"/api/" OR resp.header["content-type"].cont:"json"
- what changes something: req.method.regex:"^(POST|PUT|PATCH|DELETE)$"
- ids in the path: req.path.regex:"/[0-9]+(/|$)"
- logins: req.path.regex:"(login|signin|auth|token|session)"
- one host, no assets: req.host.eq:"app.acme.com" AND preset:"no-images" AND preset:"no-styling"
- errors: resp.code.gte:500

To hunt: list the API calls, pick requests with ids, users or addresses in them, read one or two, then test them with request_as (test accounts) or http_request. The user makes a test account from a recorded login with /accounts from ID NAME: logins are hidden from you.
