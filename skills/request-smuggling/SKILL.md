---
name: request-smuggling
description: "HTTP request smuggling testing (CL.TE/TE.CL). Use when testing front-end/back-end desync on HTTP servers."
metadata:
  user-invocable: "true"
---

# HTTP Request Smuggling

Other users share the connection behind the proxy: a wrong probe breaks their requests. Many programs forbid it: read the
rules first. curl repairs such requests: use a raw socket (python ssl, below) or the user's Burp.

Find it
1. Is there a front and a back? A Via header, a CDN, two kinds of error page. HTTP/2 in front (curl -sI --http2) with an old
   server behind is the best case.
2. Time, CL.TE first: the front counts bytes, the back reads chunks.
   Transfer-Encoding: chunked + Content-Length: 4, body "1\r\nA\r\nX"
   The probe itself hangs, as the back waits for the next chunk. The same with a right length doesn't. Five times each.
   Only if that shows nothing, TE.CL: Content-Length: 6, body "0\r\n\r\nX". On a CL.TE site this one hurts others.
3. CL.0: a correct POST to an address that expects no body (a static file, a redirect), its body
   "GET /zzq404 HTTP/1.1\r\nX-A: b", then a normal request for / on the same connection. A 404 for /: the back didn't read the
   body.
4. Nothing? Hide Transfer-Encoding from one side: a space before the colon, a tab after it, "xchunked", the header twice with
   another value. Over HTTP/2: a content-length that is too small (H2.CL), or transfer-encoding: chunked (H2.TE).

Confirm, at a quiet hour
   The probe with a harmless prefix (GET /zzq404) on one connection, and at once a normal request of yours on ANOTHER one,
   to the same address. Yours gets the 404. Three times, then stop. If it was somebody else's request that was hit, stop and say so.

Proof
- Both requests byte for byte, both answers, the times, and the same without the prefix. Describe in words what a prefix could
  do here (pass the front's rules, reach /admin).
- Never: catch other people's requests, poison the cache, send scripts, leave half a request open.

Do not report
- Two answers on one connection: that is pipelining. Except in CL.0, prove it across two connections.
- One slow answer. A 400 or 501 for a strange header. A scanner's hit without the steps above.

## Reference

A raw request and its time (HOST must be in scope):
```python
import socket, ssl, time
def send(host, raw, wait=10):
    s = ssl.create_default_context().wrap_socket(socket.create_connection((host, 443), wait), server_hostname=host)
    s.settimeout(wait); t = time.time(); s.sendall(raw)
    try: answer = s.recv(4096)
    except TimeoutError: answer = b"(nothing)"
    s.close()
    return round(time.time() - t, 1), answer[:80]
def clte(host, path="/", cl=4):
    return (f"POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/x-www-form-urlencoded\r\n"
            f"Content-Length: {cl}\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nA\r\nX").encode()
```
The comparison with a right body: chunks "1\r\nA\r\n0\r\n\r\n" and Content-Length: 11.

Confirming CL.TE: Content-Length is the whole body's length, so the front sends all of it, and the back stops at the 0:
```
0\r\n\r\nGET /zzq404 HTTP/1.1\r\nX-A: b
```
Confirming TE.CL: one chunk that holds the whole prefix request (with a Content-Length of its own, larger than its body), its size
in hex, then 0; the outer Content-Length counts only the line with the size.

Spellings of the header, one at a time:
```
Transfer-Encoding : chunked
Transfer-Encoding:<tab>chunked
Transfer-Encoding: xchunked
Transfer-Encoding: chunked  +  Transfer-encoding: cow
```
Client-side desync: the site itself ignores Content-Length on some address (CL.0), and a browser can send that request from another
page. Only HTTP/1.1, and shown in your own browser.

Tools: Burp's HTTP Request Smuggler, [smuggler](https://github.com/defparam/smuggler), [h2csmuggler](https://github.com/BishopFox/h2csmuggler).
They send many probes: only if the rules allow it. Method: https://portswigger.net/web-security/request-smuggling/finding

## Also: h2c
- curl -i --http1.1 https://H/ -H 'Connection: Upgrade, HTTP2-Settings' -H 'Upgrade: h2c' -H 'HTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA'      101 through the proxy = a tunnel past its rules:
  h2csmuggler -x https://H https://H/admin
- Kestrel behind a proxy: dotnet-web.
