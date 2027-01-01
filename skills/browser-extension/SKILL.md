---
name: browser-extension
description: "Browser extension testing (Chrome, Edge, Firefox). Use when the target is an extension, a .crx or .xpi file, or manifest.json with content_scripts, permissions, externally_connectable or nativeMessaging."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Browser extensions

An extension may do what no web page may: read other sites, cookies, tabs. The bug is a web page that gets the extension to do this for it.
Test one only if the program names it. The user has to bring the file: a download, or the folder PROFILE/Extensions/ID/VERSION.

Open it
- unzip -q x.crx -d ext     (.xpi too; a warning about extra bytes at the start is normal)
- jq '{manifest_version,permissions,host_permissions,background,content_scripts,externally_connectable,web_accessible_resources,content_security_policy}' ext/manifest.json
- grep -rnE 'onMessage|onMessageExternal|onConnect|addEventListener\(.message|sendNativeMessage|connectNative|innerHTML|executeScript|cookies\.' ext

Who can talk to it? From the outside in
1. Every page in content_scripts.matches: a content script that listens to window messages or reads the page's elements. A check
   event.source === window doesn't help: the page itself is the attacker. Follow what it passes on with runtime.sendMessage.
2. Pages in externally_connectable.matches, handled by onMessageExternal. Without that key no web page can connect, but every other extension
   can. Does the list hold a whole domain where users can have pages, or a site with an xss? From such a page's console:
   chrome.runtime.sendMessage('EXTENSION_ID', {type:'TYPE'}, console.log)
3. web_accessible_resources: a page of the extension that acts on its own address (location.search, hash), or that can be framed and clicked
   (clickjacking).
4. A program on the computer (nativeMessaging): what does it do with the fields: a command, a path?

What does the background do with a message?
- Which types are there, and does it check sender.origin or sender.url, or only the type? sender.id is the same for all its own content scripts,
  so it doesn't say which page spoke.
- Bad ends: fetches an address from the message with the user's cookies and gives the answer back; gives out cookies or chrome.storage; runs
  code in a tab; changes settings or the server's address; innerHTML in a page of the extension.
- innerHTML in a content script runs in the page's origin, not in the extension's: it is an xss on every site where the script runs.
- Password managers and wallets: do they fill a frame of another site or a hidden field? Does the question to the user show the true site?

Try it: the user loads the folder at chrome://extensions (developer mode) in a fresh profile, opens your test page, and watches the console of the
page and of the service worker. Write him the page and the exact steps.

Proof
- An ordinary test page of yours gets something it must not: a marker cookie you set on a second site of yours, or an action in your own account.
  Give the extension's ID, version and the browser.

Do not report
- Wide permissions alone, that a site can see the extension is installed, minified code, a public key in it, calls that you made from the
  extension's own console.

Fix
- Check sender.origin against a fixed list, take ids instead of addresses in messages, narrow matches, activeTab instead of all sites.
