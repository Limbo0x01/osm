---
name: odata
description: "OData APIs ($filter, $expand, $orderby): reading hidden columns and other people's rows. Use when addresses have /odata/, /_api/, /api/data/v9.x, /sap/opu/odata, $metadata or @odata.context."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# OData

The query language comes with the framework, and the checks are often only on the plain request.

1. curl -s H/PATH/$metadata (quote the $): all types, fields, relations and functions. Public in many products: a map, no finding.
2. As user A, your own two accounts:
   - $filter: count the rows with and without: ?$filter=OwnerId eq 'B' , ... or 1 eq 1 , and ne instead of eq. Does /$count tell more than the list?
   - $expand=Owner,Orders($expand=Customer): does the relation skip the check of the other table? Nested: each level is a new chance.
   - $select=passwordHash,email: refused? Then use it in $orderby or $filter=startswith(passwordHash,'a'): order or number of rows give a hidden field away, letter by letter. Your own record.
   - By key: /Orders(5), /Orders(5)/Customer, /Customers(7)/Orders. (idor)
   - Without $top: all rows? $top=100000 (one try, small).
3. Changes: PATCH and POST with fields the page never sends (mass-assignment); PUT on /Orders(5)/$links or $ref ties things to others.
4. $batch: many requests in one. Are rights and limits checked for each part?
5. Functions and actions from $metadata: call each as the low user.
6. Without a login: Power Pages /_api/TABLE , SharePoint /_api/web/lists , SAP /sap/opu/odata/sap/ (sap). Lists of people or contacts here are the classic finding.

Values are bound, so sql-injection is rare; look for it in own extensions. Errors that name columns help.

Proof: account B's record, or your own hidden field, read as A, with the count of requests. Stop at the first.
Do not report: $metadata, $filter that works on your own rows.
Fix: row rights in the query itself, not in the page; allow-list for $filter, $orderby and $expand; a maximum page size.
