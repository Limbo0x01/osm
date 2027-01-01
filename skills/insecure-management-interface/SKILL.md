---
name: insecure-management-interface
description: "Exposed admin/management interface testing. Use when you find an admin panel, device UI, actuator, or management port reachable without strong auth or network restriction."
metadata:
  user-invocable: "true"
---

# Insecure Management Interface

## Shortcut
Hunt exposed admin surfaces: `/admin`, `/manager`, device web UIs, framework actuators (`/actuator/*`), DB/management ports. Test for no-auth access, default creds, and plaintext HTTP. Spring Boot actuators are a top hit — `/actuator/env`, `/heapdump`, `/jolokia` can leak secrets or reach RCE.

## Detection
```bash
nuclei -u https://t -t http/exposed-panels -t http/default-logins -t http/exposures
```
- Panel loads without auth, or default creds (`admin:admin`, vendor defaults) work.
- `/actuator` returns JSON of endpoints -> enumerate them.
- False positives: a login page alone isn't a finding; a panel behind SSO/VPN as intended isn't exposed. Confirm it's reachable from your (unauthorized) position and grants access.

## Payloads
Spring Boot actuators:
```
/actuator            /actuator/env           /actuator/heapdump    (-> grep secrets)
/actuator/mappings   /actuator/httptrace     /actuator/loggers
/actuator/jolokia    /actuator/gateway/routes (-> RCE paths)
```
Common panels/ports: `/admin`, `/administrator`, `/wp-admin`, `/manager/html` (Tomcat), `:9200` (Elasticsearch), `:8080` (Jenkins), `:5601` (Kibana), `:15672` (RabbitMQ), `:27017` (Mongo).

## Bypasses
- Path/ACL bypass to reach a blocked panel: `/admin/`, `/admin;/`, `/./admin`, `/%2e/admin` (see reverse-proxy skill).
- IP allowlist on the panel -> spoof `X-Forwarded-For`/`X-Real-IP`.

## Escalation & Impact
- Default/no-auth admin = full app/device control. Actuator `env`/`heapdump` -> creds/tokens -> deeper access. Jolokia/gateway -> RCE.
- Demonstrate with a read-only proof (leaked secret, admin dashboard screenshot), not destructive changes.

## Tools
- nuclei (panels/default-logins/exposures), [Spring Boot actuator exploitation notes](https://www.veracode.com/blog/research/exploiting-spring-boot-actuators), httpx for mass panel discovery.

## References
- https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Insecure%20Management%20Interface
- https://www.veracode.com/blog/research/exploiting-spring-boot-actuators

## Also: debug pages and proxies
- Go: /debug/pprof/cmdline (arguments, often passwords), /debug/pprof/goroutine?debug=2, /debug/vars. Django: /__debug__/.
- Traefik 8080 /api/rawdata; Envoy 9901 /config_dump, /clusters; HAProxy /haproxy?stats, 8404 /stats;csv; Kong 8001 /routes, /services. Read only: /quitquitquit switches Envoy off.
- JBoss: /jmx-console/, /web-console/ServerInfo.jsp, /invoker/JMXInvokerServlet, /status?full=true. An open invoker is code.
- Grafana, Prometheus, Zabbix, Splunk, Kibana: monitoring-platforms. Keycloak: keycloak.
