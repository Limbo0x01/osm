---
name: entra-id
description: "Microsoft 365 and Entra ID (Azure AD) tenant testing. Use when a target signs in through login.microsoftonline.com, or you have a tenant user or Graph token: app consent, Conditional Access gaps, guests, directory roles."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Entra ID and Microsoft 365

The login is the border here: who may sign in how, and which apps hold more rights than people. Use test accounts of the client.
Before you start: the tenant belongs to the client, and login.microsoftonline.com and graph.microsoft.com are in the scope, or nothing below
gets out of the sandbox. Azure resources (VMs, storage, keys): cloud-misconfiguration. OAuth bugs in their own app: oauth.

Without a login
1. curl -s https://login.microsoftonline.com/DOMAIN/v2.0/.well-known/openid-configuration   (the tenant ID is in issuer)
2. curl -s "https://login.microsoftonline.com/getuserrealm.srf?login=x@DOMAIN"   Managed = Microsoft checks the password,
   Federated = their own login server does.

With a test user
3. The user signs in and gives you a Graph token (az account get-access-token --resource-type ms-graph). Keep it out of notes.
   In each command first: T=TOKEN; mg() { curl -s -H "Authorization: Bearer $T" "https://graph.microsoft.com/v1.0/$1"; }
   Claims: scp = rights through the user, roles = rights of an app itself.
4. mg me/transitiveMemberOf          groups and roles of this user
   mg policies/authorizationPolicy   may users register apps, consent to apps, invite; what guests can read
   mg me/ownedObjects                apps this user owns
   mg identity/conditionalAccess/policies   needs Policy.Read.All; a 403 for a normal user is right
5. For every app the user owns: mg "servicePrincipals(appId='APPID')/appRoleAssignments" = the rights it was GRANTED. The
   appRoles of an app are only what it offers to others.
6. Ways up
   - The owner of an app can add a secret and become the app. Serious if it holds RoleManagement.ReadWrite.Directory,
     AppRoleAssignment.ReadWrite.All or Application.ReadWrite.All.
   - Conditional Access gaps: an excluded group, one platform or app left out, device code flow allowed.
   - Users may consent to any app. Guests read the whole directory. Secrets in SharePoint or Teams.

Older tools (roadrecon) ask the old Azure AD Graph, which Microsoft has retired: errors there say nothing about the tenant.

Answers to a login (AADSTS number)
- 50126 wrong password. 50034 no such user. 50053 locked or blocked: stop. 50057 disabled.
- 50076, 50079: MFA is asked for, so it is no bypass. 53003: Conditional Access blocked it. 50055: password expired.

Ask first
- Password spray: lockout starts at 10 failures (3 in US Government), and wrong tries may also lock the account in the local domain.
- Adding a secret or a consent: one, on a test app, one Graph read with it, then remove it and show that it is gone.
Never: change a Conditional Access policy (it can lock everybody out), read real mailboxes or chats, send device code links to staff.

Proof: the test user's own claims plus one thing it should not reach. For an app: the owner entry and the granted right. For a gap: one
sign-in of the test user without MFA, with time and correlation ID.

Do not report: tenant ID or login type are public; a user can list users (default); an app with Directory.Read.All alone; a policy in report-only
mode without asking; missing MFA policies while security defaults are on.

Seen by defenders / fix
- Sign-in logs (error code, client app, device code as protocol); audit log: credentials added to an app, consent, role member added.
- Block device code flow, consent only by admins, no normal users as owners of strong apps, MFA that can't be phished for admins,
  managed identities instead of secrets.

## Also: hybrid accounts, family tokens, dynamic groups, outside apps
- Hybrid: the sync account (MSOL_..., Sync_...) can usually read every password hash of the domain, and the computer account AZUREADSSOACC$ signs cloud
  logins and hardly ever gets a new password. The sync server, AD FS and pass-through agents are as precious as a DC. Finding: ordinary admins reach them.
- A refresh token of one "family" app works for the others, with no new consent: Office d3590ed6-52b3-4102-aeff-aad2292ab01c, Azure CLI
  04b07795-8ddb-461a-bbee-02f9e1bf7b46, Teams 1fec8e78-bce4-4aaf-ab1b-5451cc387264. So one stolen token reaches mail, files and ARM.
- Dynamic groups that hold a role or an app: does membershipRule read a field that the user or a guest may write?
- Federated credentials of apps (az ad app federated-credential list --id ID): a loose subject lets another repository sign in as the app.
- Service principals are not covered by the rules for users. Domain.ReadWrite.All and Policy.ReadWrite.ConditionalAccess are top rights too.
- Does a name exist? POST https://login.microsoftonline.com/common/GetCredentialType {"Username":"u@DOMAIN"}: IfExistsResult 0 or 5 or 6 yes, 1 no. One or
  two names of your own; many calls get false answers.
