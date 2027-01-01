---
name: passkeys
description: "Passkeys and security keys (WebAuthn, FIDO2): what the server must check at registration and login. Use when navigator.credentials, publicKey, attestation or assertion shows up in scripts or requests."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Passkeys (WebAuthn)

The browser does its part; the finding is what the server forgets. Two accounts of your own, and change one field at a time in a login that works.

Get a key that you can bend
- Chrome's developer tools, WebAuthn tab: virtual authenticator. Then change the requests in the proxy.
- Or a small program: P-256 key; with "attestation":"none" the server takes any. authData = sha256(rpId) + flags (0x45 registering, 0x05 login: present and verified) + counter (4 bytes) + at registering aaguid, id length, id, key
  {1:2,3:-7,-1:1,-2:x,-3:y} as CBOR. Login: ES256 over authData + sha256(clientDataJSON). Everything base64url without =.

Login, each must fail
1. A valid answer of account A together with B's userId, name or mail in the request. Logged in as B = takeover. The user must come from the key that signed.
2. The same answer twice; an answer to a challenge of another session; one that is old; one without a challenge having been asked for.
3. origin in clientDataJSON: https://evil.test, https://site.test.evil.test, https://evilsite.test, http://. rpIdHash of another name. type webauthn.create instead of get.
4. Flag "verified" off (0x01) where the site demands it: then a stolen key is enough.
5. A counter that goes back. 0 every time is normal for synced passkeys.
6. One byte of the signature changed: control.

Registering and managing
- Can a passkey be added or removed with only an old session, without a fresh proof? By CSRF? For another userId?
- The same credential id for a second account: refused?
- excludeCredentials and allowCredentials: do they tell which names exist?
- The weakest way in counts: does a password or a mail link still open an account that has a passkey? (account-takeover, mfa-bypass)

Proof: the changed request and what it opened, next to the unchanged one.
Do not report: attestation none, counter 0, "the browser would refuse".
Fix: a maintained library; challenge in the session, one use; exact origin and rpId; user from the stored credential; fresh login before changes.
