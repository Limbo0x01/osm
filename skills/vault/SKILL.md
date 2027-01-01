---
name: vault
description: "HashiCorp Vault and OpenBao (port 8200): what is open, what a token may reach, weak set-up. Use when you meet X-Vault-Token, VAULT_ADDR, hvs. tokens, role_id and secret_id, or a pod that logs in to Vault."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# HashiCorp Vault

One token may open every secret of a company. So read rights, not secrets: capabilities tell what a token could do without doing it.

Without a login: curl -s https://H:8200/v1/sys/health and /v1/sys/seal-status      version and state, public on purpose. /ui is normal.

With a token that you were given, or found (T; found ones: ask before use)
1. curl -s -H "X-Vault-Token: $T" H/v1/auth/token/lookup-self      policies, ttl, renewable. root in policies, or ttl 0 = finding already.
2. H/v1/sys/internal/ui/mounts      which engines this token sees. Names of policies: -X LIST H/v1/sys/policies/acl , then read each.
3. POST H/v1/sys/capabilities-self {"paths":["secret/data/prod","sys/policies/acl/x"]}      rights without reading anything.
4. KV version 2: LIST MOUNT/metadata/ , read MOUNT/data/NAME. Read one harmless or agreed name.

Logins found in code or pods
- role_id and secret_id: POST /v1/auth/approle/login. A pod's token: POST /v1/auth/kubernetes/login {"role":"R","jwt":"..."}. AWS and JWT logins the same way.
- A role bound to service account * or namespace *, or a JWT role without bound_claims: any pod or repository gets its secrets.

Rights that are ways up: create or update on sys/policies, sys/auth, auth/*/role; sudo; auth/token/create without limits; database/creds/ROLE of an admin role; pki role with allow_any_name; transit key with exportable.

As a reader for the owner
- vault audit list is empty: nobody can tell later who read what. Root token never revoked. secret_id_ttl=0 and secret_id_num_uses=0. Database engine whose first password was never rotated (vault write -force database/rotate-root/DB: the
  owner does it). TLS off. Unseal keys with one person or in the repository.

Never: sys/seal, revoke, rotate, writes.
Proof: lookup-self, the policy line, capabilities for the path. Values stay masked.
Do not report: sys/health, the login page.
