---
name: sso-provisioning
description: "SCIM, directory sync and single sign-on set-up between companies. Use when a target has /scim/v2, user provisioning with Okta or Entra ID, domain verification, or tenants that bring their own SSO."
metadata:
  user-invocable: "true"
  credit: "written for osm, with ideas from security-agent-skills (MIT), see LICENSES"
---

# SCIM and company logins

A customer's directory creates, changes and removes users in the target. So one customer holds a strong key. The question is whether it
reaches beyond his own company. The login itself is saml-injection and oauth.
You need two test companies (A and B), both yours, with admin rights. Without them only step 1 is possible: ask the user.

1. Without a token:   curl -si 'https://HOST/scim/v2/Users?count=1'     must be 401. Other paths: /api/scim/v2, /scim/v2/COMPANY_ID, /scim.
   /ServiceProviderConfig, /Schemas and /ResourceTypes only describe the service and may be open.
2. The token: can a normal member make or read it? Does an ordinary API key work here too? Does it die when SCIM is switched off or its
   maker leaves?
3. A's token on B's things: GET /Users/B_USER_ID, GET /Groups/B_GROUP_ID, and a search:
   curl -s -G 'https://HOST/scim/v2/Users' -H "Authorization: Bearer TOKEN_A" --data-urlencode 'filter=userName eq "b@b.test"'
4. Take over by mail address, the serious one. With A's token create a user with the address of your account in B:
   curl -s 'https://HOST/scim/v2/Users' -H "Authorization: Bearer TOKEN_A" -H 'Content-Type: application/scim+json' -d \
   '{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"b@b.test","emails":[{"value":"b@b.test","primary":true}],"active":true}'
   Is B's existing account now linked to A? Is its name, address or login changed? Can A log in as it, or see its data?
   The same by changing userName or emails of a user that A has, and by A's own login server sending the address b@b.test.
5. Domains: may A switch on SSO for b.test without showing that the domain is his? Does a proof stay valid when the domain is removed from A?
6. Rights: fields such as roles, userType or an extension in /Schemas; a group that is mapped to owner. It counts only if the person who
   sends it has fewer rights than he gets.
7. Leaving: PATCH a test user with
   {"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false}]}
   Then try his open session, his API keys and his password. The same after DELETE. Note how long it takes.
8. With SSO forced: does the old password login, a reset or an invite still let him in?

What the answers mean
- 200 on a change may hide that the field was ignored: read the user again.
- 409 "uniqueness" says that an address exists somewhere. Weak alone.
- 404 for B's ids: right.

Least harm: only users you made. Put changed addresses back, delete the test users.

Proof
- The request with A's token, and B's account before and after, both companies yours. For leaving: the time of the switch-off and a later answer with
  the old session.

Do not report
- An admin who makes an admin in his own company, an open ServiceProviderConfig, a token without an end date, a delay that the help pages name.

Fix
- Every query bound to the token's company; link only accounts of a proven domain, after the user agrees; no customer changes an account that
  others use too; switching off ends sessions and keys.
