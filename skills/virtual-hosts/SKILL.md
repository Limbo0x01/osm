---
name: virtual-hosts
description: "Virtual host enumeration. Use when one IP may serve multiple sites, to find hidden vhosts (admin/staging/internal) or the real origin behind a CDN/WAF via the Host header."
metadata:
  user-invocable: "true"
---

# Virtual Hosts

## Shortcut
Fuzz the `Host` header against the target IP with gobuster/ffuf and diff responses — a different title/length/status means a distinct vhost (admin, staging, internal apps). To get past a CDN/WAF, ask the origin's own address for the real domain. Every address must be in scope before you ask it.

## Detection
- Baseline the default-host response, then fuzz vhosts; flag responses that differ in length/status/title.
- Is it the origin? The same page for the name, another one for an invented name, and no CDN header.
- False positives: catch-all vhosts return the same page for everything. Require a *meaningfully different* response (new app, different cert SAN, different error page), not minor byte changes.

## Payloads
```bash
gobuster vhost -u http://10.10.10.10 -w subdomains.txt --append-domain --domain target.com
ffuf -w vhosts.txt -u http://10.10.10.10/ -H "Host: FUZZ.target.com" -ac
curl -H "Host: admin.target.com" http://10.10.10.10/
curl -k --resolve admin.target.com:443:10.10.10.10 https://admin.target.com/   # https: the name goes into TLS too
```
Indicators of a distinct vhost: different HTML title/meta, different Content-Length/status, custom error page, cert SANs listing other domains.

## Bypasses
- WAF/CDN in front: the user looks up old addresses (SecurityTrails, crt.sh, Shodan: not reachable from here); mail headers and subdomains without the CDN give more.
- Blocked default host -> try `localhost`, internal names, `127.0.0.1`, or the raw IP as Host.

## Escalation & Impact
- Hidden admin/staging/internal vhosts -> unauthenticated functionality, debug endpoints, secrets. Origin found -> the filter's rules no longer apply.
- Proof: a non-public site's content, or a request that the CDN blocks and the origin answers.
- Do not report: an origin address alone, a default page, a name that answers the same as an invented one.

## Tools
- [gobuster](https://github.com/OJ/gobuster) vhost, ffuf (`-ac` auto-calibrate), [VhostFinder](https://github.com/wdahlenburg/VhostFinder), [hakoriginfinder](https://github.com/hakluke/hakoriginfinder).

## References
- https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Virtual%20Hosts
- https://wya.pl/2022/06/16/virtual-hosting-a-well-forgotten-enumeration-technique/

## Also: F5 cookie
- BIGipServerNAME=1677787402.36895.0000: first number, its 4 bytes backwards, is the address (10.1.1.100), second, 2 bytes swapped, the port (8080).
