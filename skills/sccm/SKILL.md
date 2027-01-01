---
name: sccm
description: "SCCM / Microsoft Configuration Manager in a domain: find the site servers, who may reach the secrets in them, and what can be relayed. Use when LDAP shows mSSMSManagementPoint, a host answers on /SMS_MP, or clients run CcmExec."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# SCCM / Configuration Manager

It installs software as SYSTEM on every client, so whoever owns the site owns the machines. Most steps past reading register a device or need a relay: those are changes, ask first.

Find it
- nxc ldap DC -u U -p P -M sccm , or ldapsearch for (objectClass=mSSMSManagementPoint), fields dNSHostName and mSSMSSiteCode. dig SRV _mssms_mp._tcp.DOMAIN
- sccmhunter.py find -u U -p P -d DOMAIN -dc-ip DC , then sccmhunter.py show -all
- curl -s 'http://MP/SMS_MP/.sms_aut?MPLIST' answers without a login where plain HTTP is allowed. It names servers, nothing more.

Check, in this order
1. May an ordinary user read the files on the distribution points (shares SCCMContentLib$, SMSPKGD$)? Look for names of scripts and unattend files, and grep those for passwords. Count, don't collect.
2. Network Access Account: is one still set? Every client can decrypt it, so its rights are the finding. On a client where you are admin with leave:
   Get-CimInstance -Namespace root\ccm\policy\Machine\ActualConfig -ClassName CCM_NetworkAccessAccount      shows that it is there (the values are protected, that is enough).
3. Task sequences and collection variables can hold a domain join account. PXE boot without a password gives them to anybody on that network. The user or the admin answers this from the console.
4. Client push: is "allow fallback to NTLM" on, and which account? It logs in with admin rights to whatever computer is found.
5. Relay: is SMB signing required on the site server and the database server, and extended protection on the SQL server? nxc smb HOSTS --gen-relay-list out.txt. A relay from the site server to its database is the whole site: show only that it
   is possible.
6. Who is Full Administrator in the console, and is anybody from the helpdesk among them?

Never: deploy, change a collection, register a device without leave, push a client.

Proof: the setting, the account's name and rights, or one file's name and a masked line.
Seen: new device records, NTLM logins of the site server's account from a strange address.
Fix: HTTPS or Enhanced HTTP and no Network Access Account, PXE password, no NTLM fallback, signing and extended protection, tier-0 care for all its servers.
Do not report: that SCCM is there, MPLIST alone.
