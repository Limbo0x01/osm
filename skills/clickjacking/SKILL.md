---
name: clickjacking
description: "Clickjacking / UI redressing testing. Use when a sensitive action page can be loaded in an iframe cross-origin (no X-Frame-Options / CSP frame-ancestors)."
metadata:
  user-invocable: "true"
---

# Clickjacking

## Shortcut
First check if the page frames: put the target in an `<iframe>` on your origin. If it renders and you are still logged in there, it counts. Then overlay a transparent framed sensitive action (delete account, change email, transfer, OAuth consent) under a decoy button and line up the click. If a frame-buster script fires, neutralize it with `sandbox`.

## Detection
```bash
curl -s -o /dev/null -D - https://target/settings/delete | grep -iE 'x-frame-options|content-security-policy'
```
- Check the page with the action, with a GET: headers differ from page to page.
- No `X-Frame-Options: DENY/SAMEORIGIN` and no CSP `frame-ancestors` -> frameable.
- Does the login cookie travel? Look at `Set-Cookie`: Chrome sends a cookie without `SameSite=None; Secure` to another site only on a top-level GET, never into a frame. Then the frame shows the login page and there is no finding, except from a subdomain of the same site. Firefox and Safari keep cookies in frames apart too.
- Open your test page in a browser that is logged in: does the frame show YOUR data? Only then line up the click.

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
- JS frame-buster (`if(top!=self)top.location=self.location`): kill scripts with `<iframe sandbox="allow-forms" ...>` (no `allow-scripts`).

## Escalation & Impact
- Chain one click into: account deletion, email/password change (-> ATO), OAuth app authorization, fund transfer, or toggling a security setting (MFA off).

## Proof
- Your page on another site, a logged-in test account, one click, and the changed state after it. Name the browser and its version.

## Do not report
- A missing header alone. Login, logout and public pages.
- An action that asks for the password again or needs text typed in.

## Tools
- Burp (check response headers), [clickjack PoC generator](https://github.com/machine1337/clickjack), browser devtools to tune overlay coordinates.

## References
- https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Clickjacking
- https://portswigger.net/web-security/clickjacking

## Also: double click, no frame needed
- A window of yours asks for a double click, closes on the first press, and the second lands on the target's "Allow" behind it. X-Frame-Options, frame-ancestors and SameSite don't stop it. Test on
  one-click consent and approval pages, own account. Fix: buttons stay off until the mouse moved or a key was pressed. Many programs rate it low.
