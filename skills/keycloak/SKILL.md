---
name: keycloak
description: "Keycloak as the login server: realms, clients, service accounts, token exchange, admin API. Use when addresses have /realms/NAME/ or /auth/realms/, or you hold a Keycloak client secret or admin login."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Keycloak

R = https://H/realms/NAME (old versions: https://H/auth/realms/NAME)

Without a login
1. curl -s R/.well-known/openid-configuration      public. Which grants, is registration_endpoint there? Realm names: master, the company's name, those in the scripts.
2. POST R/clients-registrations/openid-connect {"redirect_uris":["https://YOURS/"]} : made without a token = finding. Delete it again with the registration_access_token.
3. Self sign-up (R/login-actions/registration): does the app think everybody in the realm is an employee?
4. /admin/ reachable from the internet, version by its files; CVEs by version (knowledge).
5. Each client: redirect_uri with a wildcard, PKCE, public client with direct access grants (oauth). "Forgot password" and login: same answer for a wrong name?

With an ordinary account
- R/account: own fields that an app trusts (company, role)? Mail changed without a check, then joined to another login by mail?
- Your token at another client: does each API check aud and azp, or only the signature?

With a client secret (found or given; found: ask)
- grant_type=client_credentials at R/protocol/openid-connect/token, then read the token: resource_access."realm-management".roles. manage-users, manage-clients, manage-realm, realm-admin or impersonation = this secret is an admin. Proof: one
  GET https://H/admin/realms/NAME/users?max=1 , masked.
- Token exchange with requested_subject=YOUR_SECOND_USER: does it give a token as that user?

As a reader for the owner
- An admin of the realm master rules all realms. Apps must not use master.
- Identity providers: "trust email" with a first login that joins accounts by mail = whoever controls that provider gets in as anybody.
- Roles given to everybody by default-roles-NAME. Full scope allowed on clients. Brute force detection off. Events not saved.

Never: change or reset people, realm exports with secrets.
Do not report: the openid-configuration page, the login page, a public client by itself.
Fix: exact redirect addresses, service accounts with single roles, admin console on an inner network, audience checks in each API.
