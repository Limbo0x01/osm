---
name: virtual-hosts
description: "Virtual host enumeration. Use when one IP may serve multiple sites, to find hidden vhosts (admin/staging/internal) or the real origin behind a CDN/WAF via the Host header."
metadata:
  user-invocable: "true"
---

# Virtual Hosts

## Shortcut
Fuzz the `Host` header against the target IP with gobuster/ffuf and diff responses — a different title/length/status means a distinct vhost (admin, staging, internal apps). To bypass a CDN/WAF, find the origin IP (DNS history) and spray the real domain as `Host` against it to hit the backend directly.

## Detection
- Baseline the default-host response, then fuzz vhosts; flag responses that differ in length/status/title.
- False positives: catch-all vhosts return the same page for everything. Require a *meaningfully different* response (new app, different cert SAN, different error page), not minor byte changes.

## Payloads
```bash
gobuster vhost -u http://10.10.10.10 -w subdomains.txt --append-domain
ffuf -w vhosts.txt -u http://10.10.10.10/ -H "Host: FUZZ.target.com" -ac
curl -H "Host: admin.target.com" http://10.10.10.10/
```
Origin discovery behind a proxy/WAF:
```bash
prips 1.2.3.0/24 | hakoriginfinder -h https://target.com:443/
curl -H "Host: target.com" https://<origin-ip>/ -k      # spray real domain at found IP
```
Indicators of a distinct vhost: different HTML title/meta, different Content-Length/status, custom error page, cert SANs listing other domains.

## Bypasses
- WAF/CDN fronting: use old A records (SecurityTrails/crt.sh/Shodan) as candidate origins; whichever serves the real app with `Host: target.com` is the bypass.
- Blocked default host -> try `localhost`, internal names, `127.0.0.1`, or the raw IP as Host.

## Escalation & Impact
- Hidden admin/staging/internal vhosts -> unauthenticated functionality, debug endpoints, secrets. Origin-IP discovery -> bypass WAF/DDoS/rate-limit protection and attack the backend directly.
- Demonstrate by reaching a non-public vhost or the origin behind the CDN.

## Tools
- [gobuster](https://github.com/OJ/gobuster) vhost, ffuf (`-ac` auto-calibrate), [VhostFinder](https://github.com/wdahlenburg/VhostFinder), [hakoriginfinder](https://github.com/hakluke/hakoriginfinder).

## References
- https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Virtual%20Hosts
- https://wya.pl/2022/06/16/virtual-hosting-a-well-forgotten-enumeration-technique/
