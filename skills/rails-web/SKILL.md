---
name: rails-web
description: "Ruby on Rails testing. Use when a target shows authenticity_token, X-Runtime with X-Request-Id, a cookie like _app_session, /rails/active_storage/, /cable or Action Controller errors, or leaks master.key or secret_key_base."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Ruby on Rails

Signs: a hidden authenticity_token, csrf-token in a meta tag, cookies _NAME_session with two or three parts joined by --, X-Runtime.
Addresses follow a rule: one name gives you /orders, /orders/1, /orders/1/edit, and often the same with .json.

1. What was left open?
   /rails/info/routes and /rails/mailers exist only in development: an answer means the site runs in that mode, and its error pages
   show code and settings. /sidekiq, /good_job, /admin, /cable: do they ask for a login?
2. The same page as data: /orders/1.json, /users.json, or Accept: application/json. Templates hide fields that to_json sends. Compare both
   as two accounts (idor, personal-data).
3. Fields that the form doesn't have: user[role]=admin, user[admin]=1, user[company_id]=2 in your OWN profile (mass-assignment).
   Look for what changed, then put it back. Also nested: user[profile_attributes][verified]=1.
4. Types: id[]=1, q[x]=1, or JSON with a number or null in place of text. A JSON list as the whole body arrives as _json.
   A 500 is a lead only.
5. Filters by Ransack: ?q[user_email_start]=a. Does the number of results follow what you guess about a hidden field? orm-leak has the steps.
6. Sort and column names go into SQL as they are: ?sort=, ?order=, ?group=. prove_injection with the marker after the name.
7. Files: /rails/active_storage/blobs/redirect/SIGNED/NAME opens for everybody who has the link, without a login, and the link to the blob
   doesn't expire by default. It counts when the app hands such links to people who may not see the file.
   POST /rails/active_storage/direct_uploads needs only the CSRF token, no login, unless the app added one.
8. Versions: CVE-2019-5418 reads files where a page does render file: a request with Accept: ../../../../../../etc/passwd{{
   Fixed in 4.2.11.1, 5.0.7.2, 5.1.6.2, 5.2.2.1. Gems have their own: Gemfile.lock in a readable .git or folder names each version.

A key leaked (config/master.key, RAILS_MASTER_KEY, secret_key_base in a .env or a repository)
- master.key opens config/credentials.yml.enc, where secret_key_base and other keys stand.
- secret_key_base signs and encrypts sessions, so anyone can make one for any user. With the :marshal cookie serializer (old apps, and :hybrid while
  they change over) a made cookie runs code. That is a proof to describe, not to send.
- Show that the key is real with your OWN session cookie: it can be decrypted with it. Say where the key was, mask it, stop there.

With the source
- rg -n 'skip_before_action|permit!|html_safe|raw[ (]|constantize|public_send|Marshal\.load|YAML\.(unsafe_)?load|render .*params|redirect_to .*params|send_file'
- rg -n '(where|order|group|pluck|joins|find_by_sql|exists\?)\(?.*(#\{|params)'
- Model.find(params[:id]) where the others say current_user.orders.find(...): that is the IDOR.
- brakeman -q . if it is installed: a list of places to read, not of bugs.

Proof
- As for the bug itself: two accounts, a field that changed in your own record, PROVEN from prove_injection.

Do not report
- X-Runtime, the version alone, the CSRF token in the page, readable session ids in your own cookie, a 500 alone, a signed file link that
  only its owner gets.

## Also: Active Storage, Rack::Static
- variant(params[...]) with mini_magick: commands, CVE-2025-24293: 7.1.5.2, 7.2.2.2, 8.0.2.1. grep -rnE 'variant\(.*params' app
- Rack::Static with urls: but no root: of its own gives other files: curl --path-as-is https://H/assets/%2e%2e/config/database.yml, CVE-2025-27610: 2.2.13, 3.0.14, 3.1.12.
