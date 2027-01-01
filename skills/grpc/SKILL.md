---
name: grpc
description: "gRPC and gRPC-Web testing, also Connect. Use when requests have content-type application/grpc, a grpc-status header, paths like /package.Service/Method, .proto or _pb.js files, or port 50051."
metadata:
  user-invocable: "true"
  credit: "written for osm, with ideas from security-agent-skills (MIT), see LICENSES"
---

# gRPC

An API whose calls are methods: /package.Service/Method with a binary body. The bugs are those of any API: no login, wrong role, somebody else's id.
HTTP says 200 nearly always. The result is in grpc-status, a header or a trailer at the end.

Talk to it
- With grpcurl, if it is there (options come before the address):
  grpcurl HOST:443 list                          TLS; -insecure skips the certificate check; -plaintext is without TLS
  grpcurl HOST:443 describe pkg.Service
  grpcurl -H 'authorization: Bearer TOKEN' -d '{"user_id":"ID"}' HOST:443 pkg.Service/GetUser
  No list ("does not support the reflection API")? Use the .proto file: grpcurl -import-path DIR -proto FILE.proto ...
  Names of methods and fields are also in the page's scripts (_pb.js, _connect.js) or in the mobile app.
- With curl, an empty message (five zero bytes) over gRPC-Web:
  printf '\0\0\0\0\0' | curl -si https://HOST/pkg.Service/Method -H 'Content-Type: application/grpc-web+proto' -H 'X-Grpc-Web: 1' --data-binary @-
  Body: 1 byte 0, 4 bytes length, then the message. A part of the answer that starts with byte 0x80 holds grpc-status.
- Connect servers take plain JSON:
  curl -s https://HOST/pkg.Service/Method -H 'Content-Type: application/json' -H 'Connect-Protocol-Version: 1' -d '{}'

Codes: 0 done. 3 bad argument. 5 not found. 7 forbidden. 12 no such method. 16 not logged in.
  3 and 5 are leads: your call got as far as the input. Correct the fields and try again. Only 0 with data, or a changed state, is a result.

Test
1. List everything, then mark the methods that the page never calls: Admin, Internal, Debug, Export, Impersonate.
2. Each reading method without a token, then with a normal user's (admin-functions).
3. Ids of your second account (idor).
4. Streaming methods (Watch, Subscribe, Stream, List with many answers): their login check is set up separately from the one for simple
   calls, and is often forgotten.
5. The same method through every door: gRPC, gRPC-Web, Connect, the REST path in front of it. One door may check less.
6. Headers that the gateway sets for the inside: x-user-id, x-tenant-id, x-forwarded-user. Send them from outside with your second
   account's id. Does the answer change to that account?
7. Fields the page doesn't send (role, is_admin: mass-assignment), then the values: sql-injection, ssrf in addresses, directory-traversal.

False positives
- An empty answer with 0: fields with default values are left out, so {} can mean "nothing found". Compare with a call that must work.
- Health and reflection services are often open on purpose.

Least harm: call only methods that read (Get, List, Watch). Ask before Create, Update, Delete, Send or Run.

Proof
- The full call, status 0, and the decoded data of your other test account; next to it the same call that is refused, as a control.

Do not report
- Reflection alone, no TLS inside a private network, code 12, an error text without a secret.

Fix
- One login check for simple and streaming calls, a role per method, closed by default. The gateway deletes identity headers from outside.
