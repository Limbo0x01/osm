---
name: second-order
description: "Second-order injection: stored now, harmful later. Use when a saved name, address, file name or setting is used again by another feature: admin page, export, PDF, e-mail, report, nightly job."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Second-order bugs

Your text is stored without trouble and used carelessly later: by another feature, another program or another person. The answer to your own
request looks fine, so scanners miss it. Any kind of injection can come this way, not only SQL.

1. List what you can store: user name, display name, company, address, file name, folder, tag, webhook or picture address, template text,
   imported CSV rows, user agent and referrer, branch names.
2. Put one harmless marker into each: zq7name, zq7addr, zq7file. One field, one marker.
3. Use every feature that could read it, then search for each marker: lists, search, profile, password change, exports (CSV, PDF, ZIP), mails,
   invoices, logs in the panel, the admin of your own company, a second account, the API.
4. For each place where a marker turns up: what makes this page or file? Test its language, by changing the stored value:
   SQL query            '  against  ''        (sql-injection)
   HTML page or mail    <b>zq7</b>            (xss; also for staff, with an address of yours)
   template             {{7*7}} ${7*7}        (ssti)
   spreadsheet          =1+1                  (csv-injection)
   file tool, shell     zq7;sleep 5;.png      (command-injection), ../zq7 (directory-traversal)
   fetched later        an address of yours   (ssrf), one name per field
   PDF made from HTML   <b>zq7</b> bold?      (headless-browser, ssrf)
   log or search index  ldap-injection, nosql-injection
5. Wait: jobs run each minute, hour or night. Note when you stored what, and look again later.

SQL, shown safely
- Store x' : the later feature breaks. Store x'' : it works. Then two values that mean the same if it is a query:
  x  and  x'||'  (PostgreSQL, Oracle, SQLite),  x' '  (MySQL),  x'+'  (SQL Server). Same result as plain x: your text is part of the query.
- NEVER store OR 1=1. The later query can be an UPDATE or DELETE: a password change for user  x' OR '1'='1  changes everybody's password.
- sqlmap can do it, if the field can be overwritten and the program allows tools:
  sqlmap -r store.txt -p name --second-url "https://HOST/profile" --batch
  (--second-req FILE for a second request with its own headers). It stores a value for every guess: keep it short, and only in your account.

False positives
- The error comes at once, when storing: that is an ordinary injection. Test it there.
- The later page breaks for every odd character: compare with " and \ and a long text. Then it is a length or encoding problem.
- The marker shows up as text, rightly escaped. That is how it should be.

Proof
- Two requests: the one that stores and the one that sets it off. The difference between two values, twice, and a harmless value as control. For a
  page that staff read: the call to your address, with time and name of the field, and nothing collected beyond that.
- Afterwards put plain text back into every field.

Do not report
- "Staff might see it" without a sign that it ran. A quote that is stored but shown correctly.

Fix
- Parameters and escaping where the value is USED. Values from the own database are a stranger's text too.
