---
name: crypto-review
description: "Check how code and apps use encryption, hashes, signatures and random numbers. Use when you see AES, IV, nonce, HMAC, RSA, key derivation or encrypted values in URLs and cookies, in source or in traffic."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Is the cryptography used right?

The algorithms hold; the use fails. Ask each time: what must stay secret or unchanged, and who can see or send the value?

In code
grep -rniE 'ECB|createCipheriv|IvParameterSpec|MODE_|AESGCM|InsecureSkipVerify|rejectUnauthorized|verify *= *False|md5|sha1|Math\.random|mt_rand|rand\(\)|new Random' src
1. Secrecy without a check: CBC or CTR with no MAC: the sender can change bits. ECB shows equal blocks.
2. IV and nonce: fixed, zero, or from a counter that starts again after a restart or in a second copy of the service. With GCM one reuse gives away the signing part: finding. CBC needs an unpredictable IV.
3. Keys: in the source, one for all customers, a password used directly as a key, derived with one round of a hash. Argon2id, scrypt or PBKDF2 with enough rounds.
4. Passwords of people: fast hashes, no salt.
5. Comparing with == or .equals: in theory the time tells. compare_digest, timingSafeEqual, hash_equals. Over a network it is rarely a finding.
6. Hash of secret+message as a signature: signed-requests. Signature checked over other bytes than are used later.
7. Certificates not checked, a trust manager that never throws. In a test file it doesn't matter.
8. Random numbers for tokens from Math.random, mt_rand, time: insecure-randomness.
9. Different errors for "bad padding" and "bad content": an oracle.

In traffic, with values in cookies and addresses
- Same input, same output? No IV. Length in steps of 16 = block cipher, in steps of 1 = stream or GCM. Equal 16-byte parts = ECB.
- Flip one bit, in the middle and at the end: same answer, another error, changed text? Changed text = no check. Two kinds of errors = padding oracle: show it on your own value with a few hundred requests at most, and ask first.
- Where many companies share one key: a value made in your test company A, used in B. Is it accepted? Places that show a decrypted value (unsubscribe, view in browser, share links) read other values too: your own.

Proof: what an attacker gets: a changed role in your own cookie, a readable value, a forged signature. ctf-crypto has the attacks.
Do not report: MD5 for a file's fingerprint, SHA-1 in HMAC, "AES-128 instead of 256", a theory about time.
Fix: AES-GCM or ChaCha20-Poly1305 from a known library with random nonces, keys in a key store, one key for one purpose.
