---
name: okta
description: "Okta testing and review: sign-in rules, factors, apps, API tokens, admins, System Log. Use when a login goes to okta.com, oktapreview.com or a page with the Okta sign-in widget, or you get an Okta admin login or export."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Okta

Okta itself belongs to Okta (it has its own bug bounty); the customer's settings belong to the customer. The scope must name the customer's Okta address.
Every wrong password counts toward a lock-out of a real person. Work with accounts the user gives you.

Without a login (O = https://NAME.okta.com or their own domain)
1. curl -s O/.well-known/okta-organization      pipeline idx = Identity Engine, v1 = Classic. Public on purpose.
2. curl -s O/.well-known/openid-configuration , and O/oauth2/default/.well-known/oauth-authorization-server
   registration_endpoint stands there always; it needs a token.
3. Collect the apps: client_id, redirect_uri and scope from the sites' login links; /app/NAME/ID/sso/saml addresses.
   For each client: oauth (another redirect_uri must give an error page, not a redirect; PKCE; state), saml-injection on the app's side.
4. Is the user's own sign-in page a copy with changed scripts? Then look there for xss: it sees passwords.
5. Does a wrong name get another answer than a right one? One known account of yours and one invented, once each: sign-in, "forgot password",
   sign-up. Compare text, status and steps. Never try lists.

With an ordinary test account
1. Which factors may it use? Strong: FastPass and security keys. Weak: SMS, call, e-mail, security question, push without a number to compare.
   The weakest one allowed is the real strength: an attacker picks it.
2. Can it add a new factor, or remove one, with only the password or an old session? That is the finding behind most takeovers (mfa-bypass).
3. Does each app ask again, or is one session enough for the payroll app too? Compare an app's rule with what the user says it should be.
4. Change your own profile in /enduser/settings: may you edit a field (department, e-mail, userType) that puts you in a group or that an app
   trusts as the name? (sso-provisioning, mass-assignment)
5. Sign out, or let an admin suspend the account: do the apps' sessions go on? (session-management)
6. curl -s O/api/v1/users?limit=1 with your session: an ordinary user must get 403.

As a reader for the customer (read-only administrator, or exports)
- Super administrators: how many, which are people, does each use a security key? API tokens carry the rights of whoever made them: whose, last used?
  /api/v1/api-tokens , /api/v1/iam/assignees/users , /api/v1/groups/rules , /api/v1/policies?type=OKTA_SIGN_ON and ACCESS_POLICY , /api/v1/idps
- Group rules that make somebody an administrator from a field that HR or the user writes.
- Other identity providers under /api/v1/idps: each of them can sign people in. One nobody knows = incident-response.
- Rules with "any factor", network zones that skip the second factor, apps with an old rule, help desk staff who may reset factors of administrators.

System Log (/api/v1/logs), for cloud-logs
- user.session.start, user.authentication.auth_via_mfa (many refused pushes, then one accepted), user.mfa.factor.deactivate or .activate after a
  reset, user.account.privilege.grant, system.api_token.create, system.idp.lifecycle.create, policy.rule.update.
- The same session id from two countries or two browsers = a stolen cookie. HAR files sent to a support desk hold such cookies.

Never: password spraying, sending pushes to people, resetting somebody's factors, unlocking accounts.

Proof: your test account, the request, what it got that the rule forbids. For settings: the policy's name and the line.
Do not report: a tenant's name, the two .well-known answers, "SMS is allowed" without an app that matters behind it.
Fix: security keys or FastPass for administrators and help desk, a second strong factor before any change of factors, sessions tied to the network,
API tokens replaced by OAuth apps with few scopes.
