---
name: dependency-audit
description: "Known holes and bad versions in packages: lock files, SBOMs, images, and which of them matter. Use when given a repository, lock file or image and asked about vulnerable dependencies, or to read an npm audit, osv or grype report."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Vulnerable packages: which ones matter?

A scanner gives a hundred lines; the answer is the few whose code runs with a stranger's input.

1. Look at what is deployed: the release branch and its lock file, or better the built image.
2. Scan. They need their database from the internet, so the user may have to run them:
   osv-scanner scan source -L package-lock.json      every ecosystem; MAL-... = a version made to harm: incident-response
   govulncheck ./...      Go: only holes whose function is really called
   npm audit --omit=dev ; pip-audit -r requirements.txt ; cargo audit ; bundle audit
   syft IMAGE -o cyclonedx-json > sbom.json ; grype sbom:sbom.json      later again, without the image
3. For each serious one, four questions:
   - Is that version really there, and in the program, not only in the tests or the build?
   - Is the vulnerable function called? grep for it, also in the package between.
   - Does a stranger's input reach it, with the option the advisory needs?
   - Is there a fixed version, and does the package in between allow it (npm ls NAME, go mod why -m NAME, pip show)?
4. Order: fix-priority (known to be used in attacks, likely, reachable).
5. Also worth a line: packages nobody keeps up, a version range without a lock file, install scripts (npm config get ignore-scripts), sources that are a Git branch.

Traps
- npm audit fix --force may jump a major version, or go back: --dry-run first.
- Distributions repair old versions without a new number: grype on a Debian or RHEL image knows that only with the right package source.
- Copied code (vendor folders, one big .js) is in no lock file: look at banners (javascript-files).
- No hits when the scanner didn't know the file's format. It says how many packages it read: compare.

Result: package, version, fixed version, called or not (the line), reachable or not, what to do. "Not reachable" is a reason for later, with its proof, not for never.
Do not report in a bounty: a version alone. Free package names: dependency-confusion.
