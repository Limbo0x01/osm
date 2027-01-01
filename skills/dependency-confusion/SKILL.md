---
name: dependency-confusion
description: "Dependency confusion testing. Use when you can read a target's package manifests (package.json, requirements.txt, pom.xml) and spot internal package names not on public registries."
metadata:
  user-invocable: "true"
---

# Dependency Confusion

A build asks the public registry for a package name that exists only inside the company. Whoever holds the public name runs code there.
Publishing a package is the user's act, and only if the program allows it in writing. You find the name and the setting.

Find it
1. Names: package.json, lock files, requirements.txt, pyproject.toml, Gemfile, pom.xml, composer.json; source maps and scripts with
   node_modules/NAME or @scope/NAME; build logs, images (ci-cd).
2. Is the public name free? The registry is outside the sandbox: the user runs
   curl -s -o /dev/null -w '%{http_code}' https://registry.npmjs.org/NAME      https://pypi.org/pypi/NAME/json
   404 means free, or private, or held back by the registry. For @scope/NAME: is the scope itself free?
   Tools: confused -l npm package.json, confused -l pip requirements.txt
3. Which registry wins? That decides.
   safe: .npmrc that binds the scope to theirs (@acme:registry=...), a lock file with resolved addresses, pip with --index-url only
   open: pip --extra-index-url (pip takes the highest version of both), no lock file, npm names without a scope and no registry set,
   a private registry that also passes public packages on
4. No candidates: file:, workspace:, link:, git addresses, aliases (npm:OTHER@1), packages built into the language.

Proof
- Without publishing: the free name, the file of theirs that uses it, and the setting that asks the public registry. Call it likely.
- If the user publishes, with leave: a package that does nothing but one lookup to their own listener, with a random mark and no
  names, files or variables of the machine; a README that says who and why; taken down after.
  What still runs code: npm before 12, source packages of Python (setup.py), or the code when it is imported. npm 12 and
  pnpm 10 skip install scripts of dependencies, so no callback doesn't mean safe.
- A callback counts only from their network: mirrors and scanners install everything new.

Do not report
- A free name alone, from an old file, an example or a test folder. A name with a scope that they own.
- A callback from an unknown address.

## References
- https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Dependency%20Confusion
- https://medium.com/@alex.birsan/dependency-confusion-4a5d60fec610
- [confused](https://github.com/visma-prodsec/confused), [DepFuzzer](https://github.com/synacktiv/DepFuzzer)

## Also: npx
- npx NAME without a local install takes the public package NAME. Look for npx and npm exec in CI files and docs: is NAME free, or the command of a scoped package (@acme/x → x)? Don't register it
  without leave. Known bad or vulnerable packages: dependency-audit.
