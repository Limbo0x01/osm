---
name: tabnabbing
description: "Reverse tabnabbing testing. Use when a page opens a user-chosen link with window.open or rel=opener, so the new tab can send the old one to a fake login."
metadata:
  user-invocable: "true"
---

# Tabnabbing

## Shortcut
Today's browsers give `target="_blank"` no opener any more. Two ways are left: a script that calls `window.open(ADDRESS)` without `noopener`, and a link with `rel="opener"`. The opened page then has `window.opener` and can send the original tab elsewhere. Post a link to your page that does `window.opener.location = 'https://example.com/'`: the old tab changes its address.

## Detection
- Search the scripts for `window.open(` with an address that a user chooses, and the HTML for `rel="opener"`. Links in chats, tickets, profiles and "open in a new tab" buttons.
- Open such a link; in your page's console, `window.opener` is non-null and settable = vulnerable.

## Payloads
Vulnerable markup to look for:
```html
<a href="//attacker" target="_blank" rel="opener">click</a>
<button onclick="window.open(userLink)">open</button>     <!-- safe: window.open(userLink,'_blank','noopener') -->
```
Attacker page hosted at the posted link:
```html
<script>if(window.opener){window.opener.location="https://example.com/";}</script>
```

## Bypasses
- A `Cross-Origin-Opener-Policy: same-origin` header on the page cuts the connection. Look for a page of the app without it.

## Escalation & Impact
- The original tab goes to a page that looks like the login. It needs a click and a typed password, so it is low at best.

## Proof
- In a current browser: a second test account clicks your link, and the original tab goes to example.com by itself.

## Do not report
- `target="_blank"` without `rel`, or with `noopener` or `noreferrer` (it includes noopener): no opener in current browsers.
- Most programs refuse this class altogether. Read their list first.

## Tools
- Browser devtools (inspect `rel`/`window.opener`), Burp to grep the scripts for `window.open(`.

## References
- https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Tabnabbing
- https://owasp.org/www-community/attacks/Reverse_Tabnabbing
