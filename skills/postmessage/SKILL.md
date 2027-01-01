---
name: postmessage
description: "postMessage testing between windows and iframes. Use when scripts contain addEventListener('message'), onmessage or postMessage(x,'*'), or the page embeds login, chat, payment or editor frames."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# postMessage

Windows of different sites send each other messages. The receiver must check who sent it, the sender must say who may get it. A missing check
is only a bug if something happens with the message.

Find
- In the scripts: addEventListener("message", onmessage =, postMessage( . In minified code read the whole function, the check may be far away.
- In the browser's console: addEventListener('message', e => console.log(e.origin, JSON.stringify(e.data)))   then use the page.

Receiving: read the handler
1. Which check?
   none                                        everybody can send
   origin.includes("site.com") or indexOf      passes https://site.com.evil.test
   startsWith("https://site.com")              passes https://site.com.evil.test
   endsWith("site.com")                        passes https://evilsite.com
   a regex with a bare dot, or without ^ and $ passes look-alikes
   it only logs, and goes on                   no check
   any *.site.com                              fine only as long as no subdomain has an xss or can be taken over
2. Which shape does it want (type, action, id)? Copy a real message and change one value.
3. Where does it go? innerHTML or eval (xss), location = (open-redirect, javascript:), a script's address, a saved token or setting, a
   request with the user's login.

Sending: postMessage(DATA, '*') gives DATA to whoever holds the other window. Is there a token, a code or personal data in it? Can your page be
the one that framed or opened it?

Test page, on a server of yours with another origin. Save it as t.html:
  <iframe id="f" src="https://TARGET/PAGE"></iframe>
  <script>
  addEventListener('message', e => console.log(e.origin, JSON.stringify(e.data)));
  f.onload = () => f.contentWindow.postMessage({type:'TYPE', html:'<img src=x onerror=console.log(document.domain)>'}, '*');
  </script>
- Framing refused (X-Frame-Options, frame-ancestors)? Open it instead, from a click: w = open('https://TARGET/PAGE'), then w.postMessage(...) some
  seconds later. With Cross-Origin-Opener-Policy: same-origin that link is cut: then there is no way in by a window.
- In a frame the user is often logged out (SameSite cookies), in a window he isn't.
- The page must be opened in a real browser. Without one in the sandbox, give the user the file and say what to look for in the console.

What it means
- document.domain printed the TARGET's name: your script ran there. Your own name: it ran in your page, no finding.
- Your page printed the target's token: the sending side leaks.
- Nothing happens: wrong shape, sent before the handler was ready, or the check works. Send it again after a few seconds before you decide.

False positives: testing from the target's own console (same origin passes every check); messages of a browser extension or of developer tools.

Proof
- The page, the browser's name, and the effect in the target's origin, with your second account as the victim.

Do not report
- '*' with nothing secret in it. A missing check when the data only changes a height or a colour.

Fix
- if (e.origin !== 'https://exact.name') return; fixed types of data, no HTML; the exact name instead of '*' when sending.

## Also: null origins, nested frames
- A window opened from a sandboxed iframe has origin "null"; a check e.origin == window.origin compares "null" with "null". A frame removed right after posting makes e.source null. e.origin.match(/site.com/) has no
  ends and the dot is any letter.
- A page that sends with "*" into an inner frame: frame the page, send the inner frame to yours, and it gets the message.
