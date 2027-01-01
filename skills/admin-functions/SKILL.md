---
name: admin-functions
description: "Broken function level authorization (BFLA), vertical privilege escalation in web apps and APIs. Use when an app has roles (admin, staff, support, owner, member) and an ordinary user may reach what is meant for a higher one."
metadata:
  user-invocable: "true"
  credit: "written for osm, with ideas from Anthropic-Cybersecurity-Skills (Apache-2.0), see LICENSES"
---

# Admin functions open to ordinary users

idor is another user's object; this is an action or a page your role shouldn't have at all.

Setup
- An ordinary account, and if the program gives one (many let you make your own team) a higher one. Your own team with an owner
  and a member is the best: everything in it is yours.
- In osm: /accounts add admin, and as its private value something that stands only on an admin page.

Find the functions
1. As the higher role, use every menu and note each request. Without one: the scripts name the routes of all roles (search
   for admin, role, isAdmin, can(, permission), the API description (openapi.json, swagger), GraphQL mutations.
2. The neighbours of a guarded function (edit, export, bulk, restore) are often the ones without the check.
3. Roles of a team count as much as the site's: billing, invites, export, API keys, audit log, settings, single sign-on.
4. Guessed addresses (/admin/users, /internal/...) only where the program allows guessing.

Test, reading first
1. Each GET of the higher role with the ordinary session, then without any.
2. Refused? The same function another way: /v1/ for /v2/, the mobile or internal API, GraphQL for REST, a trailing slash,
   other case, /admin;x/, GET for POST, X-HTTP-Method-Override, X-Original-URL, .json at the end.
   request_as with {bypass} right behind the path tries the spellings for you, where guessing is allowed.
3. An action: does the server check the role before it reads the body? Send it with a required field left out, or for an
   object that doesn't exist: 403 for the ordinary user is right, 400, 404 or 422 is a lead: the role wasn't asked.
   Never try it on real users, and never with delete, ban, reset, refund or a global setting. In your own team run it for
   real, and look as the owner whether it happened.
4. The role itself: role, isAdmin, permissions or team_id in a sign-up, profile or invite (mass-assignment); a role in a
   cookie or a token (jwt). Was a member removed or made smaller: does the old session still have the old rights?

Proof
- In osm: prove_access with the higher account as owner; or an admin list that shows the other test user's private value,
  with that user as owner. An action: the ordinary user's request and the changed object as the owner sees it.
- Only a lead: 3 without a real run.

Do not report
- An admin page's empty shell or its scripts, when every request behind it is refused. A button that shows but is refused.
- Something the roles' documentation allows. A 200 that says "forbidden" in its body.

## Also: other verbs, the second door
- A rule that lists methods leaves the others open: try HEAD (often runs the GET code), PUT, PATCH and an invented verb. Proof is the effect, not a 200. A GET that changes
  something does so with HEAD too.
- Each way to give a right: invite a person, a group, edit an open invite, approve a request, default role, SSO mapping, a token that makes tokens. What one refuses, ask of the others.
