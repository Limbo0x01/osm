---
name: php-frameworks
description: "Laravel, Livewire and Symfony testing. Use when a PHP site sets laravel_session or XSRF-TOKEN, shows Ignition, Telescope, Horizon, 419 Page Expired, /_profiler or /_fragment, or leaks a .env with APP_KEY or APP_SECRET."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# PHP frameworks

The code of the framework is mostly fine. Debug mode left on, a panel without a gate and a leaked key are the bugs.

Laravel (cookies XSRF-TOKEN and NAME_session, 419 Page Expired; Livewire: wire:id, /livewire/update)
1. Files: /.env, /storage/logs/laravel.log (curl -r 0-2000), /.git/HEAD. /artisan or /composer.json visible = the web root is
   the project folder instead of public/.
2. Debug: send a wrong method with -H 'Accept: application/json'. "exception", "file" and "trace" in the answer = on.
   GET /_ignition/health-check with {"can_execute_commands":true}: if Ignition is below 2.5.2, CVE-2021-3129 runs code. The
   exploit rewrites the log file: lab only. Report health answer and version.
3. Panels: /telescope, /horizon, /_debugbar/open, /log-viewer. 403 = the gate works. Horizon's data: GET /horizon/api/stats.
   Telescope's: POST /telescope/telescope-api/requests with the cookie and the X-CSRF-TOKEN from /telescope (419 = token missing).
   It holds other people's requests: look at the list, open only your own.
4. APP_KEY found: does it fit this site? Offline, with your own cookie:
   python3 -c "import sys,base64 as b,json,hmac;from urllib.parse import unquote as u;c=json.loads(b.b64decode(u(sys.argv[1])));k=b.b64decode(sys.argv[2].removeprefix('base64:'));print(hmac.new(k,(c['iv']+c['value']).encode(),'sha256').hexdigest()==c['mac'])" 'COOKIE' 'APP_KEY'
   True is enough to report. It forges signed links and encrypted values. It is NOT a login as anyone: the cookie usually
   holds only a random session id. Code runs only if the app unserializes: SESSION_DRIVER=cookie, decrypt() on a user's value,
   or Laravel up to 5.5.40 / 5.6.29 (CVE-2018-15133). phpggc: lab only.
5. By version: /?--env=local changes the page = CVE-2024-52301 (fixed 6.20.45, 7.30.7, 8.83.28, 9.52.17,
   10.48.23, 11.31.0). Livewire 3 below 3.6.4:
   CVE-2025-54068, code without a login: report the version. Upload rules with files.*: CVE-2025-27515 (fixed 11.44.1, 12.1.1).
6. Livewire: the browser may set every public property without #[Locked] and call every public method: change an id in
   "updates" or "calls" between your two accounts (idor).
7. Signed links: change or add a parameter: it must give 403.
8. Code: $guarded = [], $request->all() in create or update (mass-assignment); whereRaw, orderByRaw (sql-injection); {!! !!}
   (xss); routes with {id} and no policy; authorize() { return true; } with no other check.

Symfony (X-Debug-Token-Link, /_wdt/)
1. /_profiler/ or /app_dev.php open: it shows requests, settings and /_profiler/phpinfo. Also try /?+--env=dev : does the
   debug bar appear? CVE-2024-50340, fixed 5.4.46, 6.4.14, 7.1.7.
2. /_fragment: 403 = on and wants a signature, 404 = off. Does a leaked APP_SECRET fit? Sign an empty call:
   python3 -c "import sys,hmac,base64 as b;from urllib.parse import quote as q;u=sys.argv[1]+'/_fragment?_path=a%3D1';print(u+'&_hash='+q(b.b64encode(hmac.new(sys.argv[2].encode(),u.encode(),'sha256').digest()),''))" https://HOST APP_SECRET
   Open the printed address: anything but 403 = the secret fits. Scheme and host must be what the app sees behind its proxy: try
   http:// too. With the secret, _controller can call PHP functions: critical. Stop at the changed status.
3. Path rules: CVE-2025-64500, fixed 5.4.50, 6.4.29, 7.3.7.

Others: /vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php (CVE-2017-9841): POST <?php echo 48211*7; answers 337477 only if it
runs. Yii: /debug/default/index, /gii. Loose == in old code: type-juggling.

Proof
- One line of the debug page or panel that should be private, the key check's result, or your two accounts side by side.

Do not report
- XSRF-TOKEN without HttpOnly (meant so), framework cookies, a panel that answers 403, /up.
