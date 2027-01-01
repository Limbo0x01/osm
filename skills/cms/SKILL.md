---
name: cms
description: "Joomla, Drupal and Magento (Adobe Commerce): version, what guests can read, known holes. Use when a page has X-Generator Drupal, /media/jui, com_content, form_key or mage-cache cookies. WordPress has its own playbook."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Joomla, Drupal, Magento

Versions first, then what a guest's request really returns. Extensions are where most holes are; the core ones below are old and still found.

Joomla
- Version: /administrator/manifests/files/joomla.xml or /language/en-GB/en-GB.xml
- 4.0.0 to 4.2.7, CVE-2023-23752: curl -s 'https://H/api/index.php/v1/config/application?public=true' gives the database login to guests. One request, mask the password, don't use it.
- Extensions: /components/com_NAME/, its manifest xml has the version.

Drupal
- Signs: X-Generator, X-Drupal-Cache, cookie SESS... or SSESS.... Version: /core/CHANGELOG.txt or /CHANGELOG.txt, often blocked; ?v= on scripts.
- CVE-2018-7600, code for guests: 7.58, 8.3.9, 8.4.6, 8.5.1. By version.
- /jsonapi lists what it has: /jsonapi/user/user, /jsonapi/node/TYPE?filter[status]=0 , /user/1?_format=json. The rights still apply: only data that comes back counts.
- /update.php open, /devel/php (runs code when the Devel module is left on), /sites/default/settings.php.bak and ~.
- Login beside the page: /user/login?_format=json (limits? second factor?).

Magento
- Signs: form_key, mage-cache-*, /static/version123/. /magento_version names the line.
- Guests: /graphql, /rest/V1/store/storeConfigs, /rest/default/V1/products: does one answer with customers, orders or carts of others? Own two accounts. Cart ids: idor.
- /app/etc/env.php(.bak) holds the database login and the key for everything; /var/log/, /var/report/, /setup/ open?
- CVE-2022-24086, code for guests: 2.4.3-p1 and 2.3.7-p2 and older without the patch. Newer: cve-exploits. Report by version and patch.
- Injected card stealers: compare the scripts of the checkout page with a clean copy. That is an incident: tell the user.

Proof: the request without a login, and private data of your own test account in it. Or the version and its CVE.
Do not report: a version alone, the admin's login page, public products.
Fix: update core and extensions, block the files above in the web server, take unused APIs away from guests.
