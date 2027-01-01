---
name: node-web
description: "Express and NestJS testing (Node.js backends). Use when a target shows X-Powered-By: Express, Cannot GET /, a connect.sid cookie or JSON with statusCode and message: guards, trust proxy, ValidationPipe, query objects, Swagger at /api-json."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Node.js backends

Recognise it
- Express: "Cannot GET /x" in HTML. NestJS: {"message":"Cannot GET /x","error":"Not Found","statusCode":404}.
- connect.sid=s%3A...: a signed session id. Nest's Swagger: its page, and the same path with -json (/api-json, /docs-json).
- Next.js pages in front: nextjs. Scripts and source maps: javascript-files.

Steps
1. Types. Send an object or a list where text is expected:
   curl -s 'https://HOST/api/items?q[a]=1'   curl -s 'https://HOST/api/items?q=1&q=2'   and {"q":{"a":1}} in JSON.
   Express 4 builds objects from ?q[a]=1, Express 5 only lists from repeated names; JSON bodies always can. A changed answer leads
   to nosql-injection, orm-leak ({"not":""} in Prisma), or a check such as includes() that a list passes.
2. Path rules. Express ignores upper case and a slash at the end: if /admin is refused, try /Admin, /admin/, //admin,
   /%61dmin with --path-as-is. A rule in the proxy or in a regex may not see them as /admin (reverse-proxy-misconfigurations).
   In code: app.use('/admin', auth) written AFTER the route, or a router mounted twice.
3. trust proxy = true: the app takes the left-most X-Forwarded-For as your address. Reach a limit with your own account, then send
   ONE request with -H 'X-Forwarded-For: 203.0.113.7'. Works again = the limit falls (brute-force-rate-limit).
4. NestJS access. Every route as nobody, as user A, as user B:
   - A RolesGuard that returns true when there is no @Roles (the documentation's own example): a forgotten @Roles opens the
     route to every user. Search the code for @Public, SkipAuth and handlers without @Roles.
   - Each GraphQL resolver, @SubscribeMessage and @MessagePattern is its own entry. Code in handleConnection is no gate:
     messages are handled before it ends. app.useGlobalGuards() doesn't cover a connected microservice unless inheritAppConfig
     is set.
5. NestJS input:
   - ValidationPipe without whitelist: true lets extra fields through: add "role":"admin" to your OWN profile and read it
     again (mass-assignment).
   - A body typed as an interface, or imported with import type, isn't checked at all. Nested objects need @ValidateNested()
     and @Type().
   - @Exclude() works only on class instances: a plain row or {...user} returns the hidden fields. Look for password or
     token fields in the answers, also in nested users.
6. Tokens: jwt.decode() instead of verify() (jwt). A session secret from an example: check connect.sid offline with badsecrets.
7. Templates: res.render(view, req.query) hands options to the engine: CVE-2022-29078 in ejs 3.1.6. A user's text as the
   template: ssti.
8. Files and commands in code: res.sendFile(path) without root, path.join(root, x) (still leaves root with ../),
   child_process.exec with a template string, $queryRawUnsafe, sequelize.literal, knex.raw.
9. Merging JSON into objects (lodash.merge, own deep merge): prototype-pollution. It changes the process for ALL users until a
   restart: lab, or only if the user agrees.

Inside a network: a Nest TCP port takes LENGTH#JSON, for example 37#{"pattern":"ping","data":{},"id":"1"}, and has no login of
its own. Only patterns that read.

Proof
- A field that is still there after a new GET, user A's request with user B's record, or the route and its missing @Roles.

Do not report
- X-Powered-By, a public Swagger, a 500 for a wrong type, pollution that only shows in your own answer.

## Also: objects in MySQL
- mysql and mysql2 turn objects into SQL: {"password":{"password":1}} or password[password]=1 becomes `password` = `password` = 1: login without a password, for your own second account. Fix: stringifyObjects, or only
  take strings.
