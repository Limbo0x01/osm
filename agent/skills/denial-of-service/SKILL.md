---
name: denial-of-service
description: "Application-layer DoS testing. Use (in-scope only) when probing resource exhaustion: XML/GraphQL/ReDoS bombs, memory blowups, inode/file-size limits, account lockout."
metadata:
  user-invocable: "true"
---

# Denial of Service

## Shortcut
> WARNING: DoS disrupts targets and is often out of scope — get explicit written approval first, and prefer a tiny PoC that proves the amplification without taking the service down.

Look for input that triggers disproportionate work: XML entity expansion (billion laughs), deeply nested GraphQL/JSON, catastrophic-backtracking regex, image/archive decompression bombs, unbounded uploads/inodes, and account lockout abuse.

## Detection
- Send a small amplifying input and measure CPU/time/memory delta vs. a normal request (e.g. a 10-level entity, a 20-char ReDoS trigger). A large delay from a tiny input = amplification.
- False positives: slowness from network/one-off load, not your payload. Repeat and correlate with payload size/depth.

## Payloads
Billion laughs (XML/SVG, if XXE-style parsing — **can OOM, use small depth to prove**):
```xml
<!DOCTYPE lolz [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;&a;&a;"><!ENTITY c "&b;&b;&b;&b;&b;">]>
<lolz>&c;</lolz>
```
Deeply nested GraphQL (alias/connection explosion):
```
query{a:users(first:100){edges{node{posts(first:100){edges{node{comments(first:100){...}}}}}}}
```
ReDoS trigger (against an evil regex): `"a"*30 + "!"`. Decompression bomb: zip/gzip of a huge zero-filled file. Fork bomb (local only): `:(){ :|:& };:`.

## Bypasses
- Depth-limited parser -> widen breadth instead of depth. Entity-expansion caps -> parameter entities / nested includes.

## Escalation & Impact
- Show the multiplier (e.g. 2KB request -> 3GB memory, or 1 request -> 30s CPU) and the resulting 5xx/timeout for other users — don't sustain the outage.
- Account-lockout DoS locks real users: demonstrate on your own test account only.

## Tools
- Burp Repeater (time responses), [regexploit](https://github.com/doyensec/regexploit) to find ReDoS, a GraphQL depth tester.

## References
- https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Denial%20of%20Service
- https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html
