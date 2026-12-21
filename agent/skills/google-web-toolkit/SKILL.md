---
name: google-web-toolkit
description: "Google Web Toolkit (GWT) app testing. Use when a target serves *.nocache.js / *.cache.js GWT-RPC endpoints and the attack surface is hidden in obfuscated JS."
metadata:
  user-invocable: "true"
---

# Google Web Toolkit (GWT)

## Shortcut
Spot GWT by `*.nocache.js` + `<hash>.cache.js` and `|`-delimited RPC POST bodies. Use GWTMap to parse the permutation, enumerate services/methods, and auto-generate RPC requests. Then probe each method (especially auth/admin ones) and audit deserialized params for EL/OGNL injection -> RCE.

## Detection
- Response/requests contain GWT-RPC payloads (pipe-delimited, strong-name header). Bootstrap `app.nocache.js` picks a `<MD5>.cache.js` permutation.
- False positives: minified non-GWT JS. Confirm the RPC wire format and the `X-GWT-Permutation` / `X-GWT-Module-Base` headers.

## Payloads
Map and probe with GWTMap:
```ps1
./gwtmap.py -u http://t/app/app.nocache.js --backup           # enumerate + save
./gwtmap.py -F <HASH>.cache.js                                 # parse local permutation
./gwtmap.py -u .../app.nocache.js --filter AuthService --rpc --color   # gen RPC
./gwtmap.py -u .../app.nocache.js --filter AuthService.login --rpc --probe   # auto-send
./gwtmap.py -u .../app.nocache.js --backup -p http://127.0.0.1:8080         # via Burp
```
Then replay generated RPC in Burp, tampering params (IDs, roles) and testing each method without auth.

## Bypasses
- Methods not linked in the UI are still callable via RPC — enumerate and hit admin/internal ones directly.
- Obfuscated permutations: `--backup` keeps a readable copy; diff across permutations for hidden methods.

## Escalation & Impact
- EL/OGNL injection in GWT-RPC deserialization -> RCE ("From Serialized to Shell"). Unauthenticated internal methods -> data access/privesc.
- Demonstrate by invoking a privileged method you shouldn't reach, or `id` via EL injection.

## Tools
- [GWTMap](https://github.com/FSecureLABS/GWTMap), [GWT-Penetration-Testing-Toolset](https://github.com/GDSSecurity/GWT-Penetration-Testing-Toolset), Burp.

## References
- https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Google%20Web%20Toolkit
- https://srcincite.io/blog/2017/05/22/from-serialized-to-shell-auditing-google-web-toolkit-with-el-injection.html
