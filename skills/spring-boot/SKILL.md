---
name: spring-boot
description: "Spring Boot testing. Use when a Java app shows a Whitelabel Error Page, /actuator, the H2 console, or runs Spring MVC, Spring Cloud Gateway or Function."
metadata:
  user-invocable: "true"
  credit: "written for osm, with ideas from Claude-BugHunter by Sachin Sharma (CC BY 4.0), see LICENSES"
---

# Spring Boot

Recognize it
- "Whitelabel Error Page", JSON errors with timestamp, status, error and path, JSESSIONID, a green leaf as favicon.

Test
1. Actuator: /actuator, also /manage, /management, /admin/actuator, /api/actuator, another port (8081, 9090); before
   version 2 without a folder: /env, /heapdump, /trace. /actuator lists what is on. A 200 counts only with the endpoint's
   own JSON, not with a login page.
   - /env, /configprops: addresses and names; values are often masked as ******
   - /heapdump: the app's memory: passwords, tokens, sessions. Every request, even for its first bytes, makes the server write
     a whole dump and stop for it. On a real target let the list in /actuator name it and ask the user; once at most. All of it
     holds customers' data. Take it whole only in a lab, or if the user says so.
     Then: strings heap | grep -iE 'password|secret|bearer|jdbc:|AKIA'
   - Current versions show only /health, mask all values and keep heapdump and shutdown off: what is open was opened by somebody.
   - /mappings: every route of the app: test those (idor, no login). /httptrace, /httpexchanges, /sessions: other
     people's cookies. /loggers, /threaddump, /jolokia (JMX over HTTP), /gateway/routes.
   - Blocked? /actuator;/env, /actuator/..;/actuator/env, /%61ctuator/env, //actuator/env with --path-as-is.
   - Never /shutdown, /restart or /pause, and no POST to /env, /refresh or /loggers on a real target: it changes the app.
2. Gateway, CVE-2022-22947 (below 3.0.7 and 3.1.1): a route with a SpEL filter, then /refresh. It changes the routes:
   only with leave, with #{48211*7}, and delete the route and refresh again after.
3. Function, CVE-2022-22963 (below 3.1.7 and 3.2.3): POST /functionRouter with the header
   spring.cloud.function.routing-expression: a SpEL expression that calls back.
4. Spring4Shell, CVE-2022-22965 (Spring below 5.2.20 and 5.3.18, Java 9+, a WAR in Tomcat): ?class.module.classLoader.URLs[0]=0
   gives 400, and the same with a name that isn't there doesn't. The public exploits write a file: lab only.
5. /h2-console: JDBC URL jdbc:h2:mem:testdb, user sa, no password. SQL there can run code.
6. SpEL in fields that build a text or a filter: ${7*7}, #{7*7}, *{7*7} (ssti). Thymeleaf: in a view's name or ?lang=.
7. Login rules by path: /admin/ with the slash, /admin;x, /admin.json, /%2e/admin: security and the app may read a path
   differently.
8. Binding: extra fields in a form or JSON (role, enabled, user.id): mass-assignment.

Proof
- The endpoint's own content with one real value in it, shortened in the report; for code, its calculated result.

Do not report
- /actuator/health or /info with nothing private. Masked values alone. An error page, or a version without a try.

## Also: false 400, gateway
- @Valid runs before @PreAuthorize: a 400 as a low user is no bypass. Send a valid body: 403 or data?
- Spring Cloud Gateway (WebFlux) with its actuator open: CVE-2025-41243: 4.3.1, 4.2.5, 4.1.11, 3.1.11.
