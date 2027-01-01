---
name: backend-service
description: "Supabase, Firebase, PocketBase and Appwrite testing. Use when the page talks straight to a hosted database: supabase.co, sb_publishable_, anon key, firebaseConfig, Firestore rules, row level security (RLS)."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Hosted backends: the database behind the page

The page talks to the database itself. The key in the page is public on purpose; the rules in the database are the only check. Test the rules.
These hosts (supabase.co, googleapis.com) must be in the scope. Always ask for one row and a count, never for the whole table.

Order, for all of them
1. Names from the scripts: .from('x'), .rpc('y'), collection(db,'x'), bucket names. 2. Read with the public key only.
3. Read as a user who just signed up. 4. Two own accounts: can A read B's row? 5. In your own row, change a field that should not be yours
(role, plan, org_id), look, put it back. 6. Functions. 7. Files.

Supabase (U=https://PROJECT.supabase.co, K=the public key, T=your access_token)
- A JWT with "role":"service_role" (decode its middle part) or a key sb_secret_ in the page skips all rules: that is a finding at once.
- curl -s "$U/auth/v1/settings" -H "apikey: $K"     is sign-up open?
- curl -si "$U/rest/v1/TABLE?select=*&limit=1" -H "apikey: $K" -H "Prefer: count=exact"
  Content-Range 0-0/1234 means 1234 rows are open to you. As a user add -H "Authorization: Bearer $T".
- The anon key no longer gets the list of tables (since April 2026). Use the scripts, and the hint in the error for a wrong name.
- curl -s "$U/rest/v1/rpc/NAME" -H "apikey: $K" -H 'Content-Type: application/json' -d '{}'
  A SECURITY DEFINER function ignores the rules. Call only names that read, never delete_ or send_.
- Own row: curl -s -X PATCH "$U/rest/v1/profiles?id=eq.MY_ID" -H "apikey: $K" -H "Authorization: Bearer $T" -H 'Content-Type: application/json' \
  -H 'Prefer: return=representation' -d '{"role":"admin"}'     Never a filter that fits other people's rows (neq, none at all).
- Files: curl -s "$U/storage/v1/object/list/BUCKET" -H "apikey: $K" -H "Authorization: Bearer $K" -H 'Content-Type: application/json' -d '{"prefix":"","limit":5}'
- Answers: 200 with [] is no finding (hidden or empty). 401 or 403 with 42501: refused, good.
- Usual causes: RLS off, USING (true), "is logged in" instead of "is the owner", a view (it runs as its owner), a rule on user_metadata
  (the user writes that himself).

Firebase (the addresses to read are in cloud-misconfiguration, item 4)
- A user without a name, where switched on: curl -s "https://identitytoolkit.googleapis.com/v1/accounts:signUp?key=APIKEY" \
  -H 'Content-Type: application/json' -d '{"returnSecureToken":true}'     It passes rules that only ask "logged in?".
  Send the idToken to Firestore as Authorization: Bearer, to the Realtime Database as ?auth=.
- Firestore: a refused list doesn't mean that a single document is refused. Try COLLECTION/KNOWN_ID too.

PocketBase: GET /api/collections/NAME/records?perPage=1. Sign up: POST /api/collections/users/records {email,password,passwordConfirm}; log in:
  POST /api/collections/users/auth-with-password {identity,password}. A rule not met: 200 with an empty list, or 404; locked: 403.
Appwrite: header X-Appwrite-Project: ID. "users" includes anonymous ones; a right on the table OR on the row is enough. X-Appwrite-Key in a page is a finding.

Proof
- The request, the count, and one record of your second account. For writing: your own row before and after.

Do not report
- The public key, a project id, a Firebase apiKey, open sign-up alone, a public catalogue.

## Also: functions and live channels
- Supabase functions: U/functions/v1/NAME (names: functions.invoke('...')). Without a token, with the anon key, as a new user: 404 not there, 401 there. Does it take user_id from the request?
- Supabase realtime: broadcast and presence channels without rules can be joined by anybody who knows the name (.channel('room:ID')). Listen only, own accounts.
- Firebase functions: https://REGION-PROJECT.cloudfunctions.net/NAME (names: httpsCallable('...')), POST {"data":{}}. Their code ignores the database rules, so it must check the user itself.
