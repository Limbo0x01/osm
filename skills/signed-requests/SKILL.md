---
name: signed-requests
description: "Signed API requests. Use when a request carries a signature, HMAC, nonce or timestamp made in the browser or app, and a changed or repeated request is refused."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Requests that are signed by the client

The key or the method is in something you were given, so you can sign too. That alone is no bug: it opens the way to test the API behind it.

1. Is it needed at all? Leave the signature out, leave it empty, send an old one again, change one field and keep it. Many servers check
   less than the client sends; if so, skip the rest. Which fields does it cover: the path, the query, the body, the user's id?
2. Find where it is made
   - Web: search the scripts for the header's name, then hmac, sha256, CryptoJS, subtle.sign, createHash. A breakpoint on fetch or
     XMLHttpRequest.send shows the caller. WebAssembly: look at what goes in and comes out.
   - Android: jadx, the header's name, Mac.getInstance, an OkHttp interceptor; in native code: playbook ctf-reverse (android has the start).
3. Write down the recipe: which parts, in which order, joined how, sorted or not, the time in seconds or milliseconds, hex or base64,
   and where the key comes from (fixed, from the login, per device).
4. Rebuild it in a few lines of Python. First make the same signature as one captured request, byte for byte, and only then change
   anything. If it differs, compare the text before hashing: an encoded space, the order of JSON keys, a newline at the end.
5. If the recipe is too tangled, let the page sign: call its own function in a browser that you drive.
6. Now test the API as any other: ids, roles, prices, limits. Developers who sign often check less behind it.

Bugs in the signing itself
- A field outside the signature that the server uses. Two fields joined without a mark between them ("ab"+"c" is "a"+"bc").
- The same request accepted twice (no nonce, or a time that isn't checked) where twice does harm: a payment, a coupon.
- One fixed key for everybody that lets you sign as another user.

Keep to the program's rules on automation: signing is for testing, not for getting around a bot protection to send more.

Do not report: a key in the app, or that you could rebuild the signature, without a bug behind it.

## Also: hash without HMAC
- MD5, SHA-1 or SHA-256 of secret+message can be made longer without the secret: hash_extender -d DATA -s SIG -a '&admin=true' -f sha256 --secret-min 8 --secret-max 32
