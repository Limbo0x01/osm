---
name: external-variable-modification
description: "PHP variable-extraction abuse. Use when PHP code calls extract()/import_request_variables()/parse_str() on $_GET/$_POST, letting you overwrite internal variables."
metadata:
  user-invocable: "true"
---

# External Variable Modification

## Shortcut
When PHP imports request data into scope (`extract($_GET)`, `import_request_variables`, `parse_str($_SERVER['QUERY_STRING'])`), you can overwrite any variable the script relies on. Set `authenticated=1`, hijack an `include` path for LFI/RCE, or (pre-8.1) pollute `$GLOBALS`. Send the target variable name as a param and watch the logic flip.

## Detection
- Source review: `extract(`, `import_request_variables(`, `parse_str(` with a single arg on user input = vulnerable.
- Black-box: guess a control variable (`admin`, `authenticated`, `debug`, `isAdmin`) and pass it; a changed response suggests it took.
- False positives: `extract($x, EXTR_SKIP)` or extracting into a fresh array doesn't overwrite existing vars.

## Payloads
Auth / flag overwrite:
```
?authenticated=1
?isAdmin=true&debug=1
```
Hijack an include/file variable -> LFI/RCE:
```
?page=../../../../etc/passwd
?template=php://filter/convert.base64-encode/resource=config.php
```
Global pollution (PHP < 8.1):
```
?GLOBALS[admin]=1
```

## Bypasses
- Variable set before extract: order matters — if extract runs after the default assignment, your value wins; if before, find a var assigned only conditionally.
- Combine with file-inclusion wrappers (`php://filter`, `data://`) once you control an include path.

## Escalation & Impact
- Auth bypass -> admin access; include-path control -> LFI -> RCE (log poisoning, PHP wrappers; see file-inclusion skill).
- Demonstrate by reaching an admin-only state or reading a protected file.

## Tools
- grep/Semgrep for the sink; Burp to spray candidate variable names.

## References
- https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/External%20Variable%20Modification
- https://cwe.mitre.org/data/definitions/473.html
