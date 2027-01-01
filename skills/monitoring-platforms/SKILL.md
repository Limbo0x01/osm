---
name: monitoring-platforms
description: "Monitoring systems as targets: Grafana, Prometheus, Alertmanager, Zabbix, Splunk, Kibana, Wazuh. Use when ports 3000, 9090, 9093, 9115, 10051, 8089, 5601, 9600 or 55000 answer or you get such a login."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Monitoring as a way in

They know every host, keep passwords to ask them, and some send commands to all of them. Without a login: what is shown? With a low login: what more can it reach?

Without a login (one read each)
- Grafana 3000: /api/health (version), /api/search, /api/snapshots , /api/org. CVE-2021-43798: 8.0.7, 8.1.8, 8.2.7, 8.3.1.
- Prometheus 9090: /api/v1/targets, /api/v1/status/config (passwords are hidden, addresses not), /api/v1/status/flags: web.enable-admin-api true?
- Alertmanager 9093: /api/v2/status. Blackbox exporter 9115: /probe?module=http_2xx&target=URL is an open ssrf. Node exporter 9100: facts.
- Zabbix: guest login on? POST /api_jsonrpc.php {"jsonrpc":"2.0","method":"apiinfo.version","params":[],"id":1}
- Kibana 5601 /api/status, Logstash 9600 /_node/pipelines, Splunk 8089 /services/server/info, Wazuh 55000.
- The maker's first password once, if the rules allow: grafana admin/admin, zabbix Admin/zabbix, wazuh wazuh/wazuh.

With a login
- Grafana: a Viewer may ask each data source: GET /api/datasources , POST /api/ds/query. The stored password works for you: which databases answer more than the dashboards show? /api/datasources/proxy/ID/PATH reaches inner
  addresses. Contact points hold webhook secrets.
- Zabbix: usermacro.get (secrets in clear?), script.get: may this user run scripts on hosts? Splunk: /servicesNS/-/-/storage/passwords with list_storage_passwords; apps on a deployment server run on every forwarder.
- Kibana: saved connectors, and spaces that see other teams' logs. Wazuh: the manager's configuration holds the cluster key, and agent.conf runs commands on all agents.
- Logs themselves: search for your own test password and token. Written there = finding.

Never: run a script, change or silence an alert, add a data source, without leave and one agreed host.

Proof: the request and the first masked line, or the right as the API shows it.
Do not report: /metrics with counters only, a version, a login page.
Fix: login everywhere, own network, data sources with read rights on what the dashboards need, no script rights for ordinary users.
