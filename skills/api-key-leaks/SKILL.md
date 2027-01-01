---
name: api-key-leaks
description: "API key / secret leak hunting. Use when you have access to source, git history, Docker images, JS bundles, or config files that might embed credentials."
metadata:
  user-invocable: "true"
---

# API Key and Token Leaks

## Shortcut
Run trufflehog against the repo/org/image first (it tries each key at its service, so add --no-verification until the user agrees: a key may be bait). Then grep JS bundles, `.env`, `config.*`, and `.git` history for key patterns. Identify which service a found secret belongs to via a regex DB, then one call that names the owner and the rights, and stop. The registry, GitHub and the key's own service are outside the scope: the user runs these.

## Detection
- Match against known patterns, e.g. `AKIA[0-9A-Z]{16}` (AWS), `AIza[0-9A-Za-z_-]{35}` (Google), `xox[baprs]-` (Slack), `ghp_`/`gho_`/`github_pat_` (GitHub), `glpat-` (GitLab), `sk_live_` (Stripe), `sk-ant-` (Anthropic). `ASIA...` is a short-lived AWS key: it needs its session token.
- False positives: example/placeholder keys (`AKIAIOSFODNN7EXAMPLE`), revoked keys, test keys. Always validate before reporting.

## Payloads
Scan with trufflehog:
```
trufflehog github --org=TARGET --no-verification
trufflehog github --repo https://github.com/x/y --issue-comments --pr-comments --no-verification
trufflehog docker --image TARGET/image --no-verification
trufflehog filesystem ./src --no-verification
trufflehog git file://. --since-commit HEAD~500 --no-verification
```
Validate a found key (examples):
```
curl https://api.telegram.org/bot<TOKEN>/getMe
aws sts get-caller-identity          # with the leaked AWS creds in env
curl -H "Authorization: Bearer <TOKEN>" https://api.github.com/user
curl https://slack.com/api/auth.test -d token=<TOKEN>
curl 'https://generativelanguage.googleapis.com/v1beta/models?key=AIza...'   # see below
```

AIza keys in a page were made to be public, until the project switched Gemini on. A list of models for that call is a finding, a 403 is not. Only the list: prompts cost the owner money.

## Bypasses
- Keys split/obfuscated in JS: beautify the bundle, search for `apiKey`, `secret`, `token`, base64 blobs.
- Removed from latest commit but alive in history: scan full git log and old tags/branches.
- Check Wayback/old JS versions for keys rotated out of the current build.

## Escalation & Impact
- What it may do comes from that one call (GitHub: the X-OAuth-Scopes header; Slack: the team and user). Reading buckets, channels or customers needs the program's leave.
- A single verified high-scope key (cloud creds, payment, PII access) is critical.
- Proof: where it lies (file, commit, address), and the answer of that one call, the key itself shortened.
- Do not report: keys made to be public (Stripe `pk_`, Firebase, Sentry DSN, a search-only Algolia key) until you show a right they shouldn't have; examples; dead keys.

## Tools
- [trufflehog](https://github.com/trufflesecurity/truffleHog) (`--results=verified` to cut noise; it tries every key it finds at its service, `--no-verification` stops that).
- [trivy](https://github.com/aquasecurity/trivy) `fs`/`image --scanners secret`.
- [keyhacks](https://github.com/streaak/keyhacks) (how to validate per service), [secrets-patterns-db](https://github.com/mazen160/secrets-patterns-db).

## References
- https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/API%20Key%20Leaks
- https://github.com/streaak/keyhacks

## Also: deleted commits, AI tools' files, bait, more clouds
- The trufflehog commands above try each key at its service. Add --no-verification until the user has agreed: a key may be bait that raises an alarm at first use, or in use by something
  that matters. A lone key that lies there to be found: report it, don't use it.
- Force-push and "delete" don't delete on GitHub: /ORG/REPO/commit/SHA still answers, also for commits of a deleted fork. Hashes stand in old pull requests, CI logs and GH Archive
  (PushEvent, payload.before). So the fix is a new key, not a new history.
- AI tools: .mcp.json, .cursor/mcp.json, .claude/settings.local.json (approved commands with passwords in them), ~/.codex/auth.json, transcripts in ~/.claude/projects. Count hits
  (grep -l), don't print values. gitleaks git --redact reads the whole history.
- LTAI... Alibaba (aliyun sts GetCallerIdentity), AKID... Tencent. Terraform Cloud: ~/.terraform.d/credentials.tfrc.json opens /api/v2/workspaces/ID/current-state-version, the whole state.
- **** in an answer: try format=raw, masked=false, show_password=true on your own record.
