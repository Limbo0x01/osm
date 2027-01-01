---
name: enterprise-apps
description: "Jira, Confluence, AEM, Jenkins, GitLab, Tomcat and WebLogic checks. Use when a target runs one of these self-hosted products: what a visitor without an account sees, open sign-up, exposed consoles, known CVEs by version."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Enterprise apps

Each product has its usual mistake: shared with "anyone", sign-up left open, or an old version. For all of them:
1. Product and exact version. 2. What does a visitor see? 3. May one register, and what opens then? 4. CVEs by version.
5. Default passwords only if the rules allow it, two tries at most. Read one record, never a dump.

Jira (version: /rest/api/2/serverInfo, public on purpose. atlassian.net = Cloud: its settings are the customer's)
- Shared with anyone: /rest/api/2/dashboard, /rest/api/2/project, /rest/api/2/search?jql=&maxResults=1 ,
  /secure/ManageFilters.jspa?filterView=popular. Cloud: /rest/api/3/filter/search, /rest/api/3/project/search.
- Old servers: /secure/ViewUserHover.jspa?username=NAME (CVE-2020-14181, before 7.13.6, 8.5.7, 8.12.0),
  /secure/QueryComponent!Default.jspa (CVE-2020-14179, before 8.5.8, 8.11.1), /rest/api/latest/groupuserpicker?query=a
  (CVE-2019-8449, before 8.4.0), ssrf in /plugins/servlet/gadgets/makeRequest (CVE-2019-8451, before 8.4.0).

Confluence (version: ajs-version-number in the page)
- /rest/api/space?limit=5, /rest/api/content?limit=1 : spaces open to visitors. Internal notes there are the finding.
- Report by version: CVE-2022-26134 (before 7.4.17, 7.13.7, 7.14.3, 7.15.2, 7.16.4, 7.17.4, 7.18.1), CVE-2023-22515
  (8.0.0 up; fixed 8.3.3, 8.4.3, 8.5.2), CVE-2023-22527 (8.0.0-8.5.3). CVE-2023-22518 (before 7.19.16, 8.3.4, 8.4.4, 8.5.3,
  8.6.1) RESETS the site and loses its data: never try it.

AEM (/etc.clientlibs/, /content/dam/)
- The dispatcher hides paths, so ask in other ways: /bin/querybuilder.json?path=/content&p.limit=1 , then
  ///bin///querybuilder.json , /bin/querybuilder.json;x='x/.ico/y' , /content.1.json , /.json?a.css
- Open consoles: /crx/de/index.jsp, /groovyconsole, /system/console. Look, run nothing.
- A bug when it gives what no page shows: users under /home, /apps, /etc. One node, no password hashes.

Jenkins (header X-Jenkins; pipelines: ci-cd)
- /signup open = anyone gets an account. Then, or as a visitor: /view/all/, /asynchPeople/, a job's console text and workspace.
  /script for somebody who isn't an administrator = code execution: println(48211*7) only. 403 there is healthy.

GitLab (/users/sign_in; the version needs a login: /api/v4/version)
- /explore, /api/v4/projects?per_page=5, /explore/snippets. "Internal" projects are open to EVERY account: open sign-up
  makes them public. In public projects read CI logs and artifacts (api-key-leaks).
- CVE-2023-7028, reset mail to a second address (fixed 16.1.6, 16.2.9, 16.3.7, 16.4.5, 16.5.6, 16.6.4, 16.7.2): only between
  your own accounts. CVE-2021-22205, code without a login (11.9 to before 13.8.8, 13.9.6, 13.10.3): by version.

Tomcat
- /manager/html (401 = there), behind a proxy /..;/manager/html with --path-as-is. With a login: GET /manager/text/list is the
  proof. Deploy no WAR.
- Port 8009 open: CVE-2020-1938 (up to 7.0.99, 8.5.50, 9.0.30) reads WEB-INF/web.xml. CVE-2025-24813 (up to 9.0.98, 10.1.34,
  11.0.2) needs a default servlet that may write, which is not the default: a version alone is no finding.

WebLogic (port 7001, /console/login/LoginForm.jsp)
- GET /console/images/%252e%252e%252fconsole.portal with --path-as-is shows the console without a login: CVE-2020-14882.
- /wls-wsat/CoordinatorPortType (CVE-2017-10271) and /_async/AsyncResponseService (CVE-2019-2725): a 200 = there, not proven.

Proof
- The request without a login, the count, and one shortened record. For code: report the version, or a sum if the user agrees.

Do not report
- A login page, serverInfo, a version without a matching CVE, projects or articles that are meant to be public.

## Also: SonarQube, Tomcat AJP, AEM, Roundcube, DNN, WSUS, Flowise
- SonarQube 9000: /api/server/version, then without a login /api/projects/search and /api/sources/raw?key=PROJECT:PATH. Private source = finding.
- Tomcat AJP 8009: nmap --script ajp-headers,ajp-methods,ajp-request. Ghostcat CVE-2020-1938 reads WEB-INF: 9.0.31, 8.5.51, 7.0.100.
- AEM: selectors and suffixes get past the dispatcher: /PAGE.html/x.css, /x.form.css/bin/querybuilder.json (CVE-2024-26029, up to 6.5.20). AEM Forms on JEE up to
  6.5.23: /adminui/debug reachable = code without a login (CVE-2025-54253). By version and path only.
- Roundcube: rcversion in the page source; CVE-2025-49113, code by any mail user: 1.6.11, 1.5.10.
- DNN: CVE-2017-9822 before 9.1.1; CVE-2025-32372 ssrf before 9.13.8; CVE-2025-52488 before 10.0.1.
- WSUS 8530/8531: CVE-2025-59287, SYSTEM without a login, patched October 2025. By patch level. Flowise: CVE-2025-59528 (3.0.5), CVE-2025-8943 (before 3.0.1).
- SharePoint: /_vti_bin/Authentication.asmx (SOAP, actions Mode and Login) is a second login beside the nice page, without its captcha or second factor.
