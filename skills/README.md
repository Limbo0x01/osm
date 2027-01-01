# Playbooks

The playbooks osm ships with. `setup.sh` copies each folder to `~/.osm/skills/` and updates the files that
nobody edited since; yours and the ones you changed stay as they are. The agent sees their names. When a bug or challenge fits one, it
loads that playbook: the first 4000 characters, plus where to read the rest and any extra files in its folder.

| Kind | Playbooks |
|---|---|
| Web and API bugs | account-takeover, api-key-leaks, android, brute-force-rate-limit, business-logic-errors, clickjacking, ci-cd, client-side-path-traversal, cloud-misconfiguration, command-injection, cors-misconfiguration, crlf-injection, cross-site-request-forgery, css-injection, csv-injection, directory-traversal, dns-rebinding, dom-clobbering, external-variable-modification, file-inclusion, file-upload, google-web-toolkit, graphql, headless-browser, hidden-parameters, host-header, idor, insecure-deserialization, insecure-management-interface, insecure-randomness, insecure-source-code-management, java-rmi, jwt, kubernetes, latex-injection, ldap-injection, mass-assignment, mfa-bypass, nextjs, nosql-injection, oauth, open-redirect, orm-leak, parameter-pollution, password-reset, prototype-pollution, race-condition, rce, regular-expression, request-smuggling, reverse-proxy-misconfigurations, saml-injection, server-side-include-injection, session-management, spring-boot, sql-injection, ssrf, ssti, subdomain-takeover, tabnabbing, type-juggling, virtual-hosts, web-cache-deception, web-sockets, xpath-injection, xs-leak, xslt-injection, xss, xxe, zip-slip |
| Method | bug-identification, fast-checking, encoding-transformations, waf-bypass, fuzzing, cve-exploits, dependency-confusion, denial-of-service |
| AI targets | ai-pentest, prompt-injection |
| Reverse engineering | rea (needs the REA MCP server: `/mcp add rea`) |
| Recon | recon-investigate, recon-network, recon-ownership, recon-names, recon-code, recon-triage, osint-methodology, osint-tools |
| Exploits and red team | exploit-chaining, exploit-development, shellcode, kernel-mitigations, edr-evasion, initial-access |
| CTF | solve-challenge, ctf-web, ctf-crypto, ctf-pwn, ctf-reverse, ctf-forensics, ctf-misc, ctf-osint, ctf-malware, ctf-ai-ml, ctf-writeup |

## Write your own

A playbook is a folder with a `SKILL.md`. Give it a `description:` front matter line (or make the first line
say what it's for), then the steps. Put it in `~/.osm/skills/<name>/`, and `/skills` lists it.
`idor/SKILL.md` is a short one to copy.

Lessons are different: osm writes them itself after a proven win (see `../lessons/`).

## Sources and licenses

- `ctf-*`, `solve-challenge`: from [ljagiello/ctf-skills](https://github.com/ljagiello/ctf-skills), MIT,
  © 2026. See `LICENSES/ctf-skills.txt`.
- These contain text of [claude-red](https://github.com/SnailSploit/Claude-Red), MIT, see `LICENSES/claude-red.txt`:
  ai-pentest, bug-identification, edr-evasion, exploit-development, fast-checking, file-upload, fuzzing, graphql,
  initial-access, insecure-deserialization, jwt, kernel-mitigations, oauth, open-redirect, osint-methodology, osint-tools,
  parameter-pollution, race-condition, rce, request-smuggling, shellcode, sql-injection, ssrf, ssti, waf-bypass, xss, xxe.
  `android`, `cloud-misconfiguration` and `kubernetes` were written for osm with ideas from it.
- The other web, method, AI, recon and exploit playbooks, and parts of those, were written from
  [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) (MIT, © 2019, see
  `LICENSES/PayloadsAllTheThings.txt`) and the public references each one links. A few payloads in `ssti` credit
  HackTricks.
- `recon-*`: written for osm after Jason Haddix's talk [Recon like an adversary](https://www.youtube.com/watch?v=SVfFpVig-nw).
  Each says which part is his and which is ours.
- `idor`, `exploit-chaining`: written for osm.
