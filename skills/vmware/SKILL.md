---
name: vmware
description: "VMware vCenter and ESXi testing. Use when a target shows the vSphere Client, /ui, /sdk, /websso or ports 902 and 427, or you hold a vSphere login: exact build without a login, CVEs by build, rights, snapshots, datastores."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# vCenter and ESXi

Whoever runs vCenter runs every machine on it. Look and count; switch nothing off, open no console of a running machine without the user's OK.

1. Exact version, no login needed (vCenter and ESXi):
   curl -sk https://H/sdk -H 'Content-Type: text/xml' -H 'SOAPAction: "urn:vim25/6.0"' -d '<e:Envelope xmlns:e="http://schemas.xmlsoap.org/soap/envelope/"><e:Body><RetrieveServiceContent xmlns="urn:vim25"><_this type="ServiceInstance">ServiceInstance</_this></RetrieveServiceContent></e:Body></e:Envelope>' | grep -oE '<(fullName|version|build|apiType)>[^<]*'
   apiType VirtualCenter = vCenter, HostAgent = one ESXi host. That it answers is normal, not a finding.
2. What is reachable? 443 /ui, /mob (object browser), /websso; 5480 setup page of the appliance; 902; 427 SLP; 22 SSH.
   From an ordinary office network or the internet: that is a finding, these belong in an admin network.
3. Compare the build, first fixed version:
   - CVE-2021-21972 (plugin upload, code without a login): 7.0 U1c, 6.7 U3l, 6.5 U3n. GET /ui/vropspluginui/rest/services/uploadova
     answering 405 only says that the plugin is there, not that it is open.
   - CVE-2021-22005 (upload, code without a login): 7.0 U2c, 6.7 U3o.
   - CVE-2023-34048 (DCERPC): 8.0 U2, 7.0 U3o. CVE-2024-38812 (DCERPC): 8.0 U3b, 7.0 U3s. Both are memory bugs: by version only.
   - ESXi CVE-2021-21974 (port 427): ESXi70U1c-17325551, ESXi670-202102401, ESXi650-202102101.
   - ESXi CVE-2024-37085: a host joined to a domain trusts a group named "ESX Admins". Whoever may create groups becomes admin. Fixed in 8.0 U3.
   6.5, 6.7 and 7.0 get no more fixes. cve-exploits for newer ones.

With a login (read only)
- T=$(curl -sk -X POST -u 'USER:PASS' https://H/api/session | tr -d '"')     7.0 and newer
  curl -sk -H "vmware-api-session-id: $T" https://H/api/vcenter/vm     also /host, /datastore, /network
- Who is an administrator? Groups such as "Domain Users" or a service account with Administrator on the top level.
- A login that may only "use" machines but can copy a disk, take a snapshot or browse a datastore can read everything in that machine.
  Name the right and one test machine. Don't copy the disk of a domain controller.
- Notes and custom fields of machines, and scripts for building them, often hold passwords. Mask them.
- Backup and monitoring accounts are usually administrators: where is their password kept?

Ask first: a snapshot (fills the disk, slows the machine), a console, a file upload. Never: exploits, power, deleting, changing a role.

Proof: version and build from step 1 with the advisory; for rights: the account, the right, one harmless object it can read.
Do not report: the version answer alone, a self-signed certificate, a login page inside an admin network.

Fix: an own network for administration, patch, a second factor at the SSO, own accounts instead of administrator@vsphere.local, ESXi lockdown
mode, SLP and SSH off. Logs: /var/log/vmware/sso/ and vCenter events for logins, new roles, exported disks; send them elsewhere.
