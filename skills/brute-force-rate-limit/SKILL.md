---
name: brute-force-rate-limit
description: "Brute force & rate-limit bypass. Use when attacking a login/OTP/token endpoint, or when 429/blocks stop you and you need IP/TLS rotation to keep going."
metadata:
  user-invocable: "true"
---

# Brute Force & Rate Limit

## Shortcut
Confirm there's no lockout/CAPTCHA, then brute-force with ffuf/Intruder. If you hit 429/blocks, rotate the source: add `X-Forwarded-For`/`X-Real-IP` with per-request IPs, use HTTP pipelining / single-connection bursts, rotate real IPs via proxychains or cloud /64 IPv6, and spoof the TLS fingerprint (JA3) with curl-impersonate if blocked at the TLS layer.

## Detection
- Send 20 bad logins fast. No lockout/delay/CAPTCHA and consistent response = brute-forceable.
- Check whether `X-Forwarded-For: 1.2.3.4` resets the counter -> header-based rate limit is bypassable.
- False positives: a stable 200 that returns "invalid" is not success. Diff response length/body/redirect, and watch for a different Location/Set-Cookie on the correct creds.

## Payloads
ffuf credential spray + IP rotation:
```bash
ffuf -w users.txt:USER -w pass.txt:PASS \
  -u https://t/login -X POST -d "username=USER&password=PASS" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -H "X-Forwarded-For: FUZZIP" -w ips.txt:FUZZIP -mc all -fr "invalid"
```
Proxychains rotation (`/etc/proxychains.conf`: `random_chain`, `chain_len = 1`, list socks5/http proxies):
```bash
proxychains ffuf -w wordlist.txt -u https://t/FUZZ
```
Burp Intruder modes: Sniper (1 field), Pitchfork (user[n]:pass[n]), Cluster bomb (all combos).

## Bypasses
- Rate limit keyed on IP -> rotate `X-Forwarded-For`, `X-Real-IP`, `True-Client-IP`, `X-Originating-IP`.
- Keyed on account -> password-spray (one password across many users) instead of many passwords per user.
- OTP/limit resets on a new session/token -> fetch a fresh CSRF/session per attempt.
- JA3/TLS fingerprint block -> [curl-impersonate](https://github.com/lwthiker/curl-impersonate), Playwright, or JA3 randomization.

## Escalation & Impact
- Valid creds -> account takeover. OTP bypass -> auth bypass. Show the successful login, not just the brute-force job.
- Note: account-lockout brute force can DoS users and is often out of scope — confirm scope first.

## Tools
- [ffuf](https://github.com/ffuf/ffuf) (`-mc all -fr <fail-string>` to isolate hits), Burp Intruder.
- [OmniProx](https://github.com/ZephrFish/OmniProx) (multi-cloud IP rotation), [curl-impersonate](https://github.com/lwthiker/curl-impersonate).

## References
- https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Brute%20Force%20Rate%20Limit
- https://portswigger.net/burp/documentation/desktop/tools/intruder/configure-attack/attack-types
