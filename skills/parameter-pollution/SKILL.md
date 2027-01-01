---
name: parameter-pollution
description: "HTTP Parameter Pollution (HPP) testing. Use when testing how a target parses duplicate or ambiguous parameters."
metadata:
  user-invocable: "true"
---

# HTTP Parameter Pollution (HPP)

Two parts of the app read the same request differently: one checks, the other acts.

Find it
1. Which value wins? ?q=aaa&q=bbb on a page that shows q, then the other way round.
   first: Java servlets, Flask, Go, Perl CGI.   last: PHP, Django, Rails.
   joined with a comma: ASP.NET, and Spring when it wants one text.   a list: Express.
   Only a start: a proxy in front may change it. Measure, for the address and for the body.
2. Where are two readers? A gateway or firewall and the app, a check and the action after it, the app and a service behind
   it (payment, search, mail).

Test
1. The same name twice: id=MINE&id=OTHER, and turned round.
2. One in the address and one in the body of the same POST.
3. Other spellings of one name: id[]=OTHER, id[0]=OTHER, ID=OTHER.
4. The same JSON key twice: {"id":MINE,"id":OTHER}. Most parsers take the last, some the first or refuse it.
5. Inside a value: name=x%26id%3DOTHER. If the app puts the value into a request of its own without encoding it, a second
   parameter appears there. Sign: x%26zz%3D1 works like x, and x%23 cuts off what the app adds after it.
6. Where it pays: email twice at the reset (password-reset), redirect_uri twice (oauth), the id that a gateway checks (idor),
   a payload in the copy that the firewall doesn't look at (waf-bypass), a price that is signed once and read twice.
OTHER is always your second account's.

Proof
- The other test account's data, or the changed action, with the plain request (only OTHER) refused beside it. Say which part
  reads which value.

Do not report
- A page that shows both values or takes the last one: that is how it works.
- A 500 for a list where a text was expected.
- GraphQL aliases and lists of queries: that is no pollution, see graphql.

## Reference

Cookies and headers have copies as well:
```
Cookie: role=user; role=admin
X-Forwarded-Proto: http
X-Forwarded-Proto: https
```
Names that one part decodes and the other doesn't:
```
id=MINE&%69d=OTHER
id=MINE&%2569d=OTHER
```
Share buttons and links that the page builds from its own address (client side): https://target/article?x=1%26u%3Dhttps://example.com
and look whether u= stands by itself in the link that the page makes.

## Also: JSON in Go
- Go's encoding/json ignores case and takes the last: {"action":"user","ACTION":"admin"}: another language in front sees only the first. A tag `json:"-,omitempty"` makes the field settable as "-".
