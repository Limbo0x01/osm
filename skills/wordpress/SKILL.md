---
name: wordpress
description: "WordPress, its plugins and themes, and WooCommerce. Use when a site shows /wp-content/, /wp-json/ or wp-login.php, or you have a plugin's PHP source: admin-ajax actions, REST routes, nonces, missing capability checks."
metadata:
  user-invocable: "true"
  credit: "written for osm, with ideas from recon-skills by Hiago Felipe (MIT), see LICENSES"
---

# WordPress

The core is rarely the hole. Plugins are: a handler that checks a nonce, or nothing, where it should ask "may this user?".

Recognise it: /wp-content/, Link: <.../wp-json/>; rel="https://api.w.org/". /wp-json/ hidden: /?rest_route=/

From outside
1. Parts: curl -s https://HOST/ | grep -oE 'wp-content/(plugins|themes)/[^/"?]+' | sort -u   on several pages (shop, form),
   and the namespaces: curl -s https://HOST/wp-json/ | jq .namespaces
   Version: /wp-content/plugins/SLUG/readme.txt, newest changelog entry ("Stable tag" can be old). ?ver= may be a cache
   number. Want two signals. Then cve-exploits with slug and version; check that each CVE really names this plugin.
2. REST: curl -s https://HOST/wp-json/NAMESPACE | jq '.routes|map_values(.methods)'   then GET what reads, without a login.
   401 or rest_forbidden = checked. 400 rest_missing_callback_param says nothing about the login: parameters are checked
   first. Fill them in, on routes that only read. With a login, a cookie without the header X-WP-Nonce counts as nobody.
3. /wp-admin/admin-ajax.php?action=NAME, names from the scripts or the source. 0 = no such action for you, -1 = wrong nonce.
4. Leftovers: /wp-content/debug.log (curl -r 0-1000), wp-config.php.bak, wp-config.php~, lists in /wp-content/uploads/.

Reading a plugin (best way to new bugs; the user gets https://downloads.wordpress.org/plugin/SLUG.VERSION.zip)
- Entries: grep -rnE 'wp_ajax_|register_rest_route|admin_post_|add_shortcode|admin_init' DIR
- Checks: grep -rnE 'current_user_can|check_ajax_referer|wp_verify_nonce|permission_callback|__return_true' DIR
- Sinks: grep -rnE 'wpdb->(query|get_)|unserialize|update_option|update_user_meta|wp_set_auth_cookie|set_role' DIR
  and grep -rnE 'move_uploaded_file|unzip_file|file_get_contents|wp_remote_get|include|do_shortcode' DIR
Put each entry beside its check. The one without is the lead.

Rules that decide
- A nonce is no permission: it only stops CSRF. Whoever can open the page that prints it may use it, and all visitors
  without a login share the same one.
- wp_ajax_X = every logged-in user, subscribers too. wp_ajax_nopriv_X = everybody. Open sign-up or a shop makes them equal.
- is_admin() asks "is this an admin page", not "is this an admin": true for a stranger on admin-ajax.php.
- edit_posts is any contributor. Only current_user_can('edit_post', $id) looks at the object (idor).
- wp_verify_nonce() just returns false: without an if it does nothing. Same: check_ajax_referer(X, false, false).
- esc_sql() without quotes, ORDER BY with sanitize_text_field(), or a variable already inside prepare()'s text: sql-injection.
- update_option with a free name, or update_user_meta with a free key (wp_capabilities): a stranger becomes administrator.
- Shortcode attributes printed without esc_attr: stored xss from a contributor.

Proof
- Own install of the same version, with a subscriber: the request and what changed. On the real site one read, or one change
  to your own object. Never change options or make an administrator there.
- A plugin's bug goes to its author, Wordfence or Patchstack; to the site's program only if it takes third-party code.

Do not report
- User names (/wp-json/wp/v2/users, ?author=1), readme.html, an open xmlrpc.php or wp-cron.php, a version alone.
- An administrator who can add code or HTML. xmlrpc "hundreds of passwords in one call": since 4.4 the first failure ends it.
