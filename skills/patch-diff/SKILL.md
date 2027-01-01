---
name: patch-diff
description: "Patch diffing (n-day, 1-day). Use when an advisory or changelog says security fix without details, to compare the old and the fixed release, name the bug, see if the fix is complete and find its variants nearby."
metadata:
  user-invocable: "true"
  credit: "written for osm, with ideas from security-agent-skills by Riyan Dhiman (MIT), see LICENSES"
---

# Patch diff

A fix shows the bug: the rule it adds is the rule that was missing. The same mistake often sits in a sibling the fix forgot.

Get both versions (internet: the user does this outside the sandbox)
- The advisory on GitHub usually links the commit; add .patch to its address. https://api.osv.dev/v1/vulns/ID lists fixed versions.
- The first fixed release and the one right before it, nothing wider:
  npm pack NAME@1.2.3 ; https://pypi.org/pypi/NAME/1.2.3/json has the sdist's address ;
  https://downloads.wordpress.org/plugin/SLUG.1.2.3.zip ; a clone with its tags

Steps
1. git diff --stat vOLD vNEW ; git log --oneline vOLD..vNEW ; git diff -w vOLD vNEW -- '*.php'
   Without a repository: diff -ruN old new | less
2. Read the changed TESTS first: they often hold the input that triggers the bug.
3. Only binaries: .NET and Java decompile well, so compare the decompiled text (ilspycmd, jadx). Native code: ghidriff OLD NEW
   or BinDiff. Look at functions that changed a little; new ones are mostly features. See rea.
4. Name the bug from what was added:
   - capability or owner check: missing access control (idor). Escape or placeholder: injection, xss.
   - realpath and prefix: directory-traversal. Fixed list of classes: insecure-deserialization. Host check: ssrf.
   - length or index check: out of bounds. a+b<a: integer overflow. Lock: race-condition. Pointer = NULL after free: use after free.
5. In the OLD version, walk back from that line to an entry (source-review). Write the conditions: login, role, setting, content type.
6. Is the fix complete? Try in the NEW version:
   - another caller of the same sink; the same value through another route, method, parameter or encoding
   - a check that runs after the use, or only in the browser, or only in one API version
   - symlinks, redirects, upper and lower case, double encoding
7. Variants: write a grep that hits only the known bug, then loosen ONE part at a time and read every hit. Stop when more than
   half is noise. Look in sibling modules, copied libraries (vendor/), and other projects of the same author.

What the answers mean
- Works on old, fails on fixed, in two lab copies that differ in nothing else: you understood it.
- Works on old and nothing else tried: maybe only your setup.
- Works on fixed: an incomplete fix. That is a new bug: to the vendor first, in private.
- "Security fix" but no changed check: look in the dependencies' lock file and in the configuration.

On a real target
- Tell the versions apart without using the bug: the hash of a script file against the release's file, a new field, another
  error text. Two signals. Linux distributions fix without changing the number.
- Then the harmless trigger only, as in cve-exploits.

Proof
- The line of the fix, the path to it in the old version, and both lab results side by side.

Do not report
- A version number alone. A CVE that is only days old: many programs give a waiting time after a patch, read the rules.
- A change that only makes code stricter, with no way in.
