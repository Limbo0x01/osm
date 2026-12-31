---
name: clickjacking
description: "Clickjacking / UI redressing testing. Use when a sensitive action page can be loaded in an iframe cross-origin (no X-Frame-Options / CSP frame-ancestors)."
metadata:
  user-invocable: "true"
---

# Clickjacking

## Shortcut
First check if the page frames: put the target in an `<iframe>` on your origin. If it renders (no `X-Frame-Options`, no CSP `frame-ancestors`), it's frameable. Then overlay a transparent framed sensitive action (delete account, change email, transfer, OAuth consent) under a decoy button and line up the click. If a frame-buster script fires, neutralize it with `sandbox`.

## Detection
```bash
curl -sI https://target/ | grep -iE 'x-frame-options|content-security-policy'
```
- No `X-Frame-Options: DENY/SAMEORIGIN` and no CSP `frame-ancestors` -> frameable.
- False positives: a frameable page with no state-changing action, or one that re-checks CSRF/origin on submit, is low/no impact. Needs a one-click sensitive action to matter.

## Payloads
Transparent overlay (opacity 0, pointer lands on the iframe):
```html
<style>iframe{opacity:0;position:absolute;top:0;left:0;width:100%;height:100%;z-index:2}
#lure{position:absolute;top:300px;left:60px;z-index:1}</style>
<div id="lure">Click to win</div>
<iframe src="https://target/account/delete"></iframe>
```
Button/form hijack (decoy triggers hidden framed action), and drag-and-drop / "double-click" variants for multi-step confirms.

## Bypasses
- JS frame-buster (`if(top!=self)top.location=self.location`): kill scripts with `<iframe sandbox="allow-forms" ...>` (no `allow-scripts`) or IE `security="restricted"`.
- onBeforeUnload prompt / repeated nav to a `204 No Content` page to cancel the buster's navigation.
- Legacy XSS filters: inject the start of the buster script via a param so the browser disables it.

## Escalation & Impact
- Chain one click into: account deletion, email/password change (-> ATO), OAuth app authorization, fund transfer, or toggling a security setting (MFA off).
- Demonstrate with a working PoC page that performs the action when the victim clicks the decoy. Static framing alone is usually informational.

## Tools
- Burp (check response headers), [clickjack PoC generator](https://github.com/machine1337/clickjack), browser devtools to tune overlay coordinates.

## References
- https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Clickjacking
- https://portswigger.net/web-security/clickjacking
