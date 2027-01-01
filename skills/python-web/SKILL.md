---
name: python-web
description: "Django, Django REST Framework, Flask and FastAPI testing. Use when a target shows csrftoken, a Werkzeug debugger or /console, a Flask session cookie, uvicorn, 422 with loc and msg, /openapi.json, or a leaked SECRET_KEY."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Python web apps

Recognise it
- Django: csrftoken, /admin/login/. DRF: {"detail":"Authentication credentials were not provided."}
- Flask: a cookie session=eyJ... or session=.eJ... with two more dots. FastAPI: 422 with {"detail":[{"loc":..,"msg":..}]}.

Steps
1. Map: /openapi.json, /docs, /redoc, /api/schema/, also below a prefix (/api/v1/openapi.json). Operations without a login:
   jq -r '.security as $s|.paths|to_entries[]|.key as $p|.value|to_entries[]|select(.value|type=="object" and ((.security//$s//[])|length==0))|"\(.key) \($p)"' openapi.json
   Only a hint: a login in middleware doesn't show there. Try each.
2. Every route and method as nobody, as user A, as user B (idor). Why it breaks:
   - DRF's default permission is AllowAny: a view without permission_classes is open. Object permissions run only in
     get_object(): not for lists, not for create, not after Model.objects.get(pk=...). An @action can have its own.
   - FastAPI: Depends(oauth2_scheme) only fetches the token's text; other code must check it. A mounted app doesn't get the
     main app's dependencies, and @app.middleware("http") never sees a WebSocket (web-sockets).
3. Extra fields (mass-assignment): is_staff, is_superuser, role, owner. Pydantic ignores unknown fields silently: a 200 proves
   nothing, read the object again. Leads in code: fields = '__all__', extra='allow', **model.model_dump() into the database.
4. Filters: ?user__password__startswith=a or ?ordering=user__password changes the list = orm-leak.
   Code that unpacks a user's dictionary into filter(**x) or annotate(**x) is SQL injection in old Django: CVE-2025-64459
   (fixed 4.2.26, 5.1.14, 5.2.8), CVE-2022-28346 (fixed 2.2.28, 3.2.13, 4.0.4).
5. Debug on
   - Django: a 404 that lists all URL patterns. Its settings hide names with KEY, SECRET, PASS, TOKEN, but not a password
     inside a DATABASE_URL or a local variable.
   - Werkzeug: a traceback or /console with EVALEX = true in the page. EVALEX_TRUSTED = false means it wants a PIN. It locks
     after 10 wrong ones: don't guess. 400 on /console can be the host check (3.0.3 and later), not "off": try -H 'Host: localhost'.
     Without a PIN, SECRET is in the page:
     curl -s 'https://HOST/console?__debugger__=yes&cmd=48211*7&frm=0&s=SECRET'
6. Keys
   - Flask: anybody can read the session: flask-unsign --decode --cookie 'COOKIE'. That is normal. Weak key:
     flask-unsign --unsign --cookie 'COOKIE' --wordlist FILE --no-literal-eval
     With the key: sign YOUR session with your second account's id, and show that page.
   - Django SECRET_KEY: sessions lie in the database by default, so it forges no login by itself. It does with the signed_cookies
     backend. Code through pickle only with PickleSerializer, gone since Django 5.0. Password reset links also need the
     user's password hash. It still signs what the app passes to django.core.signing.
7. Reset mail with another Host (host-header): ALLOWED_HOSTS = ['*'].
8. Code: render_template_string(f"...") or Template(user) (ssti); |safe, mark_safe (xss); pickle and yaml.load, also in caches and
   queues (insecure-deserialization); os.path.join with an absolute path (directory-traversal); requests.get(url) in a
   preview (ssrf); subprocess with shell=True (command-injection).

Proof
- Two accounts side by side, 337477 from the console (48211*7), or the forged session of your own account.

Do not report
- /docs or /openapi.json of a public API, a 422 with field names, csrftoken without HttpOnly, the /admin/ login page, AllowAny
  on something meant to be public, a Flask session you can read but not change.

## Also: PDF makers, Js2Py
- HTML to PDF with ReportLab before 3.6.13 (Producer in the PDF names it): a colour value is run as Python: CVE-2023-33733.
- js2py.eval_js on a user's text, up to 0.74: CVE-2024-28397; disable_pyimport() doesn't help.
