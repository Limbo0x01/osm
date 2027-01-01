---
name: graphql
description: "GraphQL security testing. Use when a target exposes a GraphQL endpoint (/graphql, /graphiql, or a POST that answers { __typename }) — introspection, authz/IDOR, injection, and batching."
metadata:
  user-invocable: "true"
---

# GraphQL

Find it
1. /graphql, /api/graphql, /v1/graphql, /query. POST {"query":"{__typename}"} answers {"data":{"__typename":"Query"}}. Also by
   GET (?query=) and by WebSocket.
2. The schema: {__schema{queryType{name} mutationType{name} types{name fields{name args{name}}}}}
   Refused? {__type(name:"User"){fields{name}}}, a line break after __schema, GET instead of POST. Then the queries in the
   app's scripts (javascript-files), and "Did you mean" in the answer to a wrong name: clairvoyance URL -o schema.json
   Only stored queries allowed? The scripts hold their ids.

Test, access first
1. As alice with bob's things: user(id:), order(id:), node(id:) with its base64 id changed (echo ID | base64 -d gives User:123).
2. The same object by another road: me{team{members{email}}}, order(id:){customer{email}}. The check is often on the first
   field only.
3. Single fields: role, email, token, internalNote, and deprecated ones. One refused field doesn't mean that all are.
4. Each mutation as a function of its own (admin-functions); extra fields in its input (mass-assignment).
5. Subscriptions by WebSocket: another user's events? Is the login checked when it connects, and still after logout?
6. Limits: five wrong codes for your own account as a: b: c: d: e: in one request, or as a list of five queries. Counted as one
   or as five? (brute-force-rate-limit)
7. Does a mutation with a cookie go by GET, or with Content-Type text/plain or a form? Then cross-site-request-forgery.
8. Arguments into sql-injection, nosql-injection, ssrf, command-injection.
No deep nesting, thousands of aliases or huge lists: that is an attack on the service.

Proof
- Bob's private value in alice's answer, and bob's own answer beside it. In osm: prove_access.
- A 200 with "errors" and null is a refusal. Read data and errors together: one part may be refused and the other given.

Do not report
- An open schema, "Did you mean" or the playground alone. No depth limit alone.
- Fields that the schema shows but that give null or an error.

## Reference

Bodies for POST, Content-Type: application/json:
```
{"query":"query{__schema{types{name kind fields{name args{name type{name kind ofType{name}}} type{name kind ofType{name}}}}}}"}
{"query":"query($id:ID!){node(id:$id){__typename ... on User{email}}}","variables":{"id":"VXNlcjoxMjQ="}}
{"query":"mutation{a:verify(code:\"000001\"){ok} b:verify(code:\"000002\"){ok}}"}
[{"query":"{me{id}}"},{"query":"{me{id}}"}]
```
A mutation by GET or as a form (CSRF):
```
GET  /graphql?query=mutation{setName(name:"x"){id}}
POST query=mutation{setName(name:"x"){id}}        Content-Type: application/x-www-form-urlencoded
```
- Hasura: does it believe x-hasura-role or x-hasura-user-id from a stranger? It should, only with the admin secret.
- Federation: {_service{sdl}} gives a part's schema, _entities(representations:[{__typename:"User",id:"2"}]){... on User{email}}
  asks an object past the gateway's checks. It should not be reachable from outside.
- Uploads follow the multipart form with "operations" and "map": file-upload.
- @defer and @stream: are the parts that come later checked as well?
Tools: [clairvoyance](https://github.com/nikitastupin/clairvoyance), [graphw00f](https://github.com/dolevf/graphw00f) (which server),
InQL in Burp.
