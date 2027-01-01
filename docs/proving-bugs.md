# Proving bugs

## Prove access bugs with two test accounts

Give osm two accounts you own on the target. It then sends requests as either one, and proves when one can read the
other's private data (IDOR) or when no login is needed at all.

**1. Register two users on the target**, such as alice and bob, and fill in their profiles with values that differ. Use only
accounts of your own, and check that the program allows them.

**2. Set the scope first.** An account belongs to the scope it was added under. After a change of `/scope`, add it again.

```
/scope app.acme.test
```

**3. Copy each login header from your browser.** Log in as alice, open the developer tools (F12) → Network, click a request to
the app's own host and look under Request Headers. Copy the whole line that carries the login, name included:
`Cookie: sid=…; other=…` or `Authorization: Bearer …`. Log in as bob in a private window, so that alice stays logged in.

**4. Add both.** osm asks two questions for each:

```
/accounts add alice
  login header of alice, …: Cookie: sid=8f2c…          hidden while you type or paste
  a value only alice may see, …: alice.k3@mail.test     Enter skips it
/accounts add bob
```

If the app needs two headers, run `/accounts add alice` again with the second one: it is added to the first. The same header
again replaces the old one, which is also how you put in a new login by hand.

**5. Add more private values.** Without one, osm can't prove that somebody else read the account's data:

```
/accounts private bob INV-7731
```

A good value has 6 characters or more, stands in the app's answers exactly as you type it, and belongs to that account alone:
an email, a phone number, an address, an invoice number. A user name that others can see is a bad one.

**6. Check, then hunt.** `/accounts` lists them, without the logins:

```
/accounts
  alice        Cookie · 1 private values · scope app.acme.test
  bob          Cookie · 2 private values · scope app.acme.test
find access-control bugs on https://app.acme.test
```

| Command | Does |
|---|---|
| `/accounts` | lists your accounts: header names, number of private values, scope |
| `/accounts add NAME` | adds an account, or gives it another or a new login header |
| `/accounts from ID NAME` | takes the login from request ID of your Caido history ([Caido](tools.md#work-with-caido)) |
| `/accounts private NAME VALUE` | adds a value only that account may see |
| `/accounts renew NAME COMMAND` | your command that prints a new login header when the old one expires |
| `/accounts login NAME` | store the login itself (address, body, user, password), so osm logs in again by itself |
| `/accounts forget NAME` | removes the account from osm, not from the target |

Names take letters, digits, `-` and `_`, but not `all` or `anonymous`.

The private values are what makes it proof: osm replays the request as the attacker, the owner and nobody, and looks for
the owner's value in the answer. The model doesn't decide, and isn't told the values.
osm checks every answer the agent gets for those values by itself, also the part the model doesn't see.
To go fast, the agent asks for an address as every account at once, for up to 40 addresses in one call, and over a range of ids (`/orders/{1-20}`, up to 30 per
request); osm answers with a table of who can read what. When it opens a page, osm also reads the page's scripts and lists
the API addresses in them, with the scripts that load later and the original code, when the site publishes its source maps. The
agent gets what matters out of them: requests with their fields, GraphQL operations, roles, flags, keys left in the code, and
browser code that trusts the address or a message. An OpenAPI description is read the same way. `{common}` at the end of an API's root
(`/api/{common}`) tries 28 usual staff lists that apps often don't link, such as `admin/users`. Many programs don't want guessed
addresses, so outside your own machine that is off until you allow it for a target with `/rules guess` (or `-guess` for one run). The same permission covers
`{bypass}` right behind a path that answers 401 or 403 (`/admin{bypass}`): osm asks for it in up to 12 other spellings (`/admin/.`, `//admin`, `/%61dmin`, …) that
a proxy and the app may read differently. An answer counts as a lead only when a name that doesn't exist, spelled the same way, gets none. All of these are GET requests inside your scope, at most 4 at a time, or 16 on your own machine.
osm also remembers which links each account gets. Add a staff account of your own (for its links osm needs no private values), and it names the pages
that only staff get linked, and tells you when one of them opens for a customer with the same content: a strong lead, which you confirm. What the staff
account itself reads there is its work, not a proven bug.
Before a hunt ends, osm goes through its log once and tells the agent what is still open: addresses it saw but never
requested, and ones where it only got strangers' objects.

When a login expires during a hunt, osm can get a new one. `/accounts login alice` stores the login itself: osm asks
for the login address, the body with `{{user}}` and `{{pass}}` where they go, and the credentials (the password is
typed hidden). When an answer is a 401, sends her to a login page, or says the session expired, osm posts that login
again inside the sandbox and takes the new token (the JSON field you named) or the cookies it sets, at most every
5 minutes; a failed login stops there instead of retrying. The credentials are never shown to the model or the logs.
A refresh token works too: put it where `{{pass}}` goes. Or `/accounts renew alice ./login-alice.sh`: your command
runs on your machine, as you, and prints the header (`Cookie: sid=…`).

Logins stay in the workspace's file under `~/.osm/workspaces`, are hidden from the model and the logs, and are never sent outside the scope they
were added under.

**Changing another user's data** is proven too, on one harmless text field (a nickname, a note). osm sends the attacker's
request with a value only osm knows, looks at the owner's page, and puts the old value back with the owner's login.
- It asks you before every one, in `yolo` mode too, and shows the request. `plan` mode never does it.
- It never sends DELETE, and never touches email, phone, login, password, role, status or money: those stay leads for you.
- If the old value can't be put back, it says so first, in red, with the old value. An email or a log line the app sent
  can't be taken back, so use test accounts only.
- Any other request as a test account that may change something (POST, PUT, PATCH, DELETE) asks as well, in every mode.
  `[ always ]` allows those for this chat, until you change the mode.
- So does a shell command that visibly sends one (`curl -X DELETE …`, `requests.post(…)`), once the chat has test accounts.
  A CTF has none, so there the shell stays free. **osm only reads the command's text**: a script in a file, or one that hides its
  method, still runs in `yolo`. Use `/mode auto` or `/mode ask` on a target where that matters.

## Prove injections

Ask "find SQL injection on http://127.0.0.1:8000". The model says where a value may reach the database, a shell, a template or a file; osm writes
every payload itself, so none of them reads data, changes anything or runs more than a multiplication or a wait. One proof takes up to 45
requests at your `/rules rate`.
- **SQL**: six conditions in a row, true and false in turn and with new numbers each time, must decide what the page shows. Blind ones
  are timed: 4 seconds, 0, 6, 0 and 4 again. In a sort order (`?sort=name`) a false condition makes the query fail. Checked on MariaDB, MySQL,
  PostgreSQL and SQLite.
- **Templates**: ten ways to write an expression. Checked on Jinja2, Twig, Nunjucks, Smarty, Mako, FreeMarker, Velocity, ERB, EJS and Pug.
- **Redirects and headers**: `/login?next={{osm}}` must send the browser to a made-up host, `/lang?set=en{{osm}}` must give the answer a header of
  osm's own, both twice with new names. Nothing is followed. Alone they are worth little, and osm tells the model to look for what they lead to.
- "Not proven" doesn't mean safe: a filter may stand in the way, or the value may go into a part of the query osm doesn't try, such as a
  table's name. What the model finds by hand there is a lead.

## Prove XSS and SSRF

- **XSS**: osm opens the page in your Chrome or Chromium, headless and inside the sandbox, as the account you choose. It is
  proven only when the page ran a script whose result osm alone knows. A stored one puts a harmless script on the target,
  so osm asks you first, every time, and tells you where it is so you can remove it.
  If a script in the address doesn't run, osm looks where it landed (text, an attribute, a string in a script, a comment, …) and tries up to
  three more that fit there. The proof names the address that ran. A stored one is never retried: osm only tells the model what would fit.
- **SSRF and XXE**: osm puts its own one-time address into the request. It is proven only when the target's server calls that
  address. By default osm listens on `127.0.0.1`, which only a target running on this machine can reach. For others:

```
/rules callback 172.17.0.1:9000                              a target in Docker on this machine
/rules callback 127.0.0.1:9000 https://your-tunnel.example   a remote target, through a tunnel you run
```

osm listens only while it waits for the call, and uses no outside callback service.

---

[← Recon and the graph](recon-and-graph.md) · [All pages](README.md) · [Tools and playbooks →](tools.md)
