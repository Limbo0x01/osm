---
name: regular-expression
description: "ReDoS / regex-limit abuse. Use when user input is matched by a regex (validation, search, WAF) — cause catastrophic backtracking, or exceed PCRE limits to bypass a filter."
metadata:
  user-invocable: "true"
---

# Regular Expression (ReDoS)

## Shortcut
If input is validated/matched by a regex, send a string that triggers catastrophic backtracking (many `a`s + a failing suffix) and watch response time spike. Separately, for PHP PCRE, overflow `backtrack_limit` so `preg_match` returns `false` — code that treats `false` as "no match" then lets your blocked input through (filter bypass).

## Detection
- Baseline a normal request, then send `"a"*30 + "!"` against a suspected evil regex; a large, input-length-scaling delay = ReDoS.
- Grep source/JS for evil patterns: nested quantifiers `(a+)+`, `(.*)*`, overlapping alternation `(a|a)+`.
- False positives: one-off network slowness. Repeat and confirm delay grows with input length.

## Payloads
Trigger inputs for evil patterns (`(a+)+$`, `([a-z]+)*`, `(a|aa)+`, `(.*a){10}`):
```
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!        # 30 'a' + mismatch
<repeat the quantified char N times, then a char that fails the anchor>
```
PCRE backtrack-limit bypass (PHP — `preg_match` returns false, not 0):
```php
$subject = str_repeat('a', 100000) . 'b';   // vs /(a+)+$/
```
Adminer-style filter bypass: prepend ~350k empty SQL comments before a blocked `ATTACH`, overflowing the regex check so it returns false and the query runs.

## Bypasses
- The ReDoS *is* the bypass: overflow the regex so a blacklist/validator fails open (returns false), letting the real payload through to SQLi/RCE.

## Escalation & Impact
- Single slow request -> app-layer DoS (thread/CPU exhaustion). Report the input-size-to-time multiplier; don't sustain an outage.
- Filter-fail-open -> whatever the bypassed control protected (SQLi, command, etc.). Higher impact than DoS.

## Tools
- [regexploit](https://github.com/doyensec/regexploit) (finds evil regexes), [redos-detector](https://github.com/tjenkinson/redos-detector), devina.io/redos-checker.

## References
- https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Regular%20Expression
- https://owasp.org/www-community/attacks/Regular_expression_Denial_of_Service_-_ReDoS
