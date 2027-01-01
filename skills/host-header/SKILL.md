---
name: host-header
description: "Host header injection testing. Use when an app builds links from the Host or X-Forwarded-Host header: password reset mails, redirects, cached pages, routing to other servers."
metadata:
  user-invocable: "true"
  credit: "written for osm, with ideas from Claude-BugHunter by Sachin Sharma (CC BY 4.0), see LICENSES"
---

# Host header

Find it
1. Send a marker and look where it comes back: Host: q7x.example, or the real Host with one of these next to it:
   X-Forwarded-Host, X-Host, X-Forwarded-Server, X-HTTP-Host-Override, Forwarded: host=q7x.example
   curl -s -H 'X-Forwarded-Host: q7x.example' URL | grep q7x    and the Location header
2. Host is refused? Try real.host:q7x, real.host.q7x.example, an absolute address in the request line with another Host,
   a second Host header. curl --connect-to or --resolve keeps the connection on the target.

What to do with it
- Password reset (also invitations and mail confirmation): ask for a reset for your own account with the header changed,
  and read the mail. The link's host is yours: whoever clicks it hands you the token. Never for another person's address.
- Cache: the marker comes back and the answer is stored (X-Cache: HIT, Age above 0) under a key without that header.
  Test only with a cache buster of your own (?cb=RANDOM): send it with the header, then the same address without; the
  marker is still there. Playbook web-cache-deception.
- Routing: Host: 127.0.0.1, localhost, an internal name or address in scope. Another app's page comes back: ssrf,
  virtual-hosts.
- Path rules: X-Original-URL: /admin or X-Rewrite-URL: /admin on a request for /. Playbook
  reverse-proxy-misconfigurations.
- OAuth and SSO: does redirect_uri or the issuer follow the Host?
- Access by name: an admin page that opens with Host: localhost.

Proof
- Reset: the mail you received, with the token in a link to your host. An answer "mail sent" proves nothing. A click on the
  link may come from a mail scanner: whose address is it?
- Cache: a clean request from another client that gets your marker. Routing: content that the normal host doesn't show.

Do not report
- The header repeated in an answer that only you get, uncached: you can't make a victim's browser send it.
- A mail whose text shows your host but whose link doesn't.
- A redirect to your host for your own request alone.

## Also: the second request
- On one connection: first a request with the right Host, then one with an internal Host. Some proxies check only the first. Compare with the same request on a fresh connection.
