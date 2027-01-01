---
name: macos
description: "macOS app security: XPC helpers, TCC privacy, URL schemes, dylib loading, Electron fuses. Use when the target is a Mac app, .app, .pkg or .dmg, or a privileged helper that runs as root."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# macOS apps

A bug here means a program with few rights gets more through the app: root by its helper, or private data by a permission the user gave
to the app. What somebody can do anyway is no bug.
osm can read the files on Linux (rea, strings, plist). Commands marked M need the user's Mac, best a new test user or a virtual machine.

Look
1. Parts: Contents/MacOS, XPCServices, Library/LaunchServices, Frameworks, Resources/app.asar.
   M: helpers in /Library/PrivilegedHelperTools and /Library/LaunchDaemons. A package: pkgutil --expand-full X.pkg out (M), read its scripts.
2. Rights of every program in it, M: codesign -dvvv --entitlements - --xml PROGRAM
   "runtime" in flags = hardened. Interesting: disable-library-validation, allow-dyld-environment-variables, get-task-allow,
   automation.apple-events.
3. Info.plist: CFBundleURLTypes, CFBundleDocumentTypes.

Test, best first
- Helper as root (XPC). Who may connect? Find shouldAcceptNewConnection. Bugs: it always says yes; it checks the process id (can be
  reused), the path or only the bundle id. Right: a code signing requirement with "anchor apple generic", the identifier and the team
  id in certificate leaf[subject.OU], for example with setCodeSigningRequirement (macOS 13 and later).
  Then each method: does a path, command, package or address from the caller get used as root? Files in /tmp that can be swapped?
  Proof: a small client of your own calls the version method; then one that writes "test" into a folder only root may write. Delete it.
- URL scheme. M: open 'SCHEME://path?x=y', then from a web page. Bugs: an action without a question, a token sent to an address from
  the link, input that reaches a command or file path, a web view that loads any page. A login that returns by scheme needs PKCE (oauth).
- Loading code. M: otool -L PROGRAM; otool -l PROGRAM | grep -A2 -E 'LC_RPATH|LC_LOAD_WEAK_DYLIB'
  Bug = a library is missing or lies where a normal user may write, and library validation is off. DYLD_INSERT_LIBRARIES works only
  without the hardened runtime or with entitlements that allow it.
  Proof: a library that writes one log line. It must win something: root, or a permission the app has.
- Electron. npx @electron/fuses read --app X.app (user, needs internet). RunAsNode, EnableNodeOptionsEnvironmentVariable or
  EnableNodeCliInspectArguments on = other programs can run code as this app. Weigh it by the permissions the app has.
- Privacy (TCC). A program without a permission gets files, camera or contacts through this app: by loading code, by scripts in a
  writable place, by an open command. Old "Allow" clicks make everything look open, so use a new user.
- Updates: http, or a file whose signature isn't checked (tls). Secrets in preferences instead of the keychain.

Not a bug
- Terminal with Full Disk Access reads private files: the user allowed it. Editing TCC.db, or anything that needs root or SIP off first.
- Removing the quarantine mark yourself. A download that starts without the usual question is one.
- No hardened runtime or no sandbox, alone. An administrator who can change files in /Applications.

Proof
- macOS and app version, the rights before and after, your client's source, one harmless effect, and that a fresh user gets the same.

Fix
- Hardened runtime with library validation, checked XPC clients, few narrow methods, no code from writable places, a question before
  actions that come from a link.

## Also: helpers, old releases, installers
- security authorizationdb read RIGHT: class allow = everybody. A helper that calls AuthorizationCopyRights with NULL checks its own rights, so every client passes.
- A check for the team id still lets an old signed release of the real app in, which may lack the hardened runtime. Is a lowest version demanded?
- Installer scripts with #!/bin/zsh ran the user's ~/.zshenv as root (CVE-2024-27822, fixed in 14.5). Also scripts that use /tmp or /Users/Shared.
- After a break-in: macos-incident.
