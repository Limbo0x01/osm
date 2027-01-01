---
name: macos-incident
description: "A Mac that may be compromised: what starts by itself, what was downloaded, logs, privacy rights. Use when asked whether a Mac is infected, about LaunchAgents, login items, quarantine or a stealer."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Is this Mac compromised?

The user runs the commands and gives you the output. Names with com.apple. are easy to fake: check path and signature.

What starts by itself
- ls -la /Library/LaunchDaemons /Library/LaunchAgents ~/Library/LaunchAgents /Library/PrivilegedHelperTools ; plutil -p FILE for each that isn't clear: ProgramArguments, RunAtLoad, a path in /tmp, /Users/Shared or a hidden folder?
- sudo sfltool dumpbtm      all background items, macOS 13 and newer. An attacker may have run sfltool resetbtm to quiet the notices.
- crontab -l, /etc/periodic, ~/.zshenv ~/.zshrc ~/.zprofile, login items, browser extensions, profiles list (a device profile nobody knows).
- launchctl list | grep -v com.apple

For a suspect program
- codesign -dv --verbose=4 FILE : who signed? spctl -a -vv APP : accepted by Apple? "adhoc" or unsigned in a start folder is a lead.
- shasum -a 256 FILE. Then malware-triage.
- Where from: xattr -p com.apple.quarantine FILE ; mdls -name kMDItemWhereFroms FILE ; sqlite3 ~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2 'select * from LSQuarantineEvent'

What it did
- log show --last 1d --predicate 'process == "sudo"' --info ; also for "tccd" (who asked for which right). System logs last some days: export today: sudo log collect --last 3d
- Rights (TCC): /Library/Application Support/com.apple.TCC/TCC.db and the same in ~/Library: full disk access, accessibility, screen recording for a program nobody knows.
- FSEvents, ~/Library/Safari/History.db, ConsoleHost: ~/.zsh_history.
- Open connections: sudo lsof -nP -iTCP -sTCP:ESTABLISHED

Stealers: a false installer or "paste this in Terminal" asks for the password once, takes browser data, keychain and wallets, and is gone in a minute, often without anything that stays. So "nothing in LaunchAgents" is no all-clear. If the
password was typed: every login saved on that Mac is lost, sessions too: incident-response.

Save first: sysdiagnose, log collect, copies of the plists and the program, with hashes. Don't delete before that.
Result: what starts, who signed it, since when, what it could read; seen or likely; what you couldn't see.
