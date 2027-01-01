---
name: network-devices
description: "Routers, switches and firewalls by their config: Cisco, Juniper, FortiGate, PAN-OS, pfSense, MikroTik. Use when you get a running-config, config.xml or .rsc file, or a login to such a device. Old VPN gateways: vpn-appliances."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Network devices and their configuration files

The file is the network's plan plus its passwords. Read it, name the line, touch nothing on the device.

Where they lie: TFTP, FTP and shares, backup tools, tickets, Git: startup-config, running-config, *.cfg, config.xml, *.rsc, *.conf.

With the user's login, reads only
- PAN-OS: key from /api/?type=keygen (user and password by POST), then /api/?type=config&action=show&xpath=/config. FortiOS: /api/v2/cmdb/firewall/policy, backup under /api/v2/monitor/system/config/backup?scope=global.
  pfSense: Diagnostics > Backup. Cisco: show running-config. Juniper: show configuration | display set.

Passwords in the file
- Cisco: password 0 clear, 7 only hidden (any decoder), 5 hashcat 500, 8 hashcat 9200, 9 hashcat 9300, 4 hashcat 5700. Junos $9$ is reversible. SNMP names, RADIUS and TACACS keys, IPsec shared keys, BGP passwords: all secrets.
- ArubaOS, MikroTik and others keep some in clear. Mask them in the report.

What to check
1. Management: telnet, http, SNMP v1 or v2c with public or write right, ssh version 1. From which networks (access-class, trusted hosts, permitted-ip)? Reachable from guests or the internet?
2. Logins: shared local admins, default names, no central login, no lock after failures, no time-out on the console.
3. Firewall rules: any-any, rules with "any" service into inner networks, rules without log, disabled and expired ones, objects with 0.0.0.0/0, admin services from outside. Order matters: a wide rule above hides the strict one.
4. Switches: trunks that carry everything, native VLAN 1, DTP on (switchport mode dynamic), no DHCP snooping, no BPDU guard on user ports. Cisco Smart Install (4786 open, "no vstack" missing).
5. Routing: OSPF, EIGRP, BGP and HSRP without keys. Logs to nowhere, no time server.
6. Version against CVEs: knowledge, vpn-appliances.

pfSense: /xmlrpc.php with an admin's login runs commands as root, so admin/pfsense on a reachable page is root. CVE-2022-31814 (pfBlockerNG up to 2.1.4_26, guests), CVE-2023-42326 (2.7.0). By version.

Proof: file, line, what it allows, and for a rule from where to where. Is it active? Say if you only saw a file, not the device.
Do not report: each best practice as its own finding. One list, the few that open something first.
