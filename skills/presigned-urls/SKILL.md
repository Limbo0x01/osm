---
name: presigned-urls
description: "Presigned and signed storage links: S3, Google Cloud, Azure SAS, CloudFront. Use when a link has X-Amz-Signature, X-Goog-Signature or sig=, or an API hands out upload or download URLs."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Presigned links

The app signs a link, and whoever has it can read or write that one file until it ends. That is meant to be so. The bug is mostly in the
endpoint that makes the link: it signs for a file that isn't yours.

Recognise
- S3: X-Amz-Signature, X-Amz-Expires (seconds), X-Amz-SignedHeaders; for uploads also a form with policy and x-amz-signature.
- Google: X-Goog-Signature. Azure: ?sv=&sp=&se=&sr=&sig= . CloudFront: Key-Pair-Id, Signature, and Policy or Expires.

Test, with two accounts of your own, A and B
1. Find the maker: the request just before the upload or download, e.g. POST /api/upload-url {"filename":"a.png"} or GET /files/ID/download.
2. As A, ask for B's id or B's key. Then play with the key: a full path, another folder, B_ID/a.png, ../B_ID/a.png, another bucket if there is a field for it.
   Fetch the link: only a delivered file counts, not the link itself.
3. Does it sign more than needed? PUT where you only read, or a key that exists: an upload replaces the old file. Try only on your own files.
4. Upload: who chooses the Content-Type? text/html or image/svg+xml that is then served from the app's own host is stored xss (file-upload). From
   the storage's own host it is mostly worth nothing.
5. Upload form: read the policy:   printf '%s' "$POLICY" | base64 -d | jq .
   ["starts-with","$key",""] allows every name; without content-length-range every size.
6. Azure: sr=b is one file, sr=c the whole container. sp: r read, w write, d delete, l list, c create. With sr=c and l in sp:
   curl "https://ACCOUNT.blob.core.windows.net/CONTAINER?restype=container&comp=list&maxresults=5&SAS"
   ss= and srt= : the link is for the whole account.
7. CloudFront with Policy: change - to +, _ to = and ~ to /, then base64 -d. A * in Resource covers more files than one.
8. Time: S3 links live 7 days at most, and end earlier when the signer's own credentials end. Long life counts only if the file is private
   and the link gets out: search engines, public pages, mails to others.

What the answers mean
- SignatureDoesNotMatch after you changed the path, the time or a parameter: right, no bug. You can't edit a signed link.
- AccessDenied "Request has expired": over. AccessDenied otherwise: the signer itself may not, or the file is missing.
- NoSuchKey: signed and allowed, there is just no such file. Ask for one that exists, in account B.

Least harm: never replace or delete a file that isn't yours. Don't list a container further than the first five names.

Proof
- As A: the request for B's file, the link, and the first line or the hash of the file, with B's own view of the same file next to it.

Do not report
- The link works without a login or after logout. The key id in it (it is no secret). A life of an hour. A public picture.

Fix
- The server builds the key from the logged-in user and checks the owner before it signs. One method, minutes instead of days, fixed type and
  size, a separate host for downloads.

## Also: type of the answer
- ?response-content-type=text/html on a file under the site's own domain: an "image" becomes xss. AWS refuses it to guests but takes it in a link signed by any account that may read; MinIO may take it from guests.
