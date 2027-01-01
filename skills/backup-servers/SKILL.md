---
name: backup-servers
description: "Backup servers as targets: Veeam, Nakivo, backup files on shares. Use when ports 9392, 9398, 9401, 9419 or 4443 are open, or .vbk, .vib, .vbm files lie on a share."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Backup servers

They hold admin logins for everything they protect, and a copy of it. A backup of a domain controller is every password of the domain.

1. Which one, which build?
   Veeam: curl -sk https://H:9419/api/v1/serverInfo -H 'x-api-version: 1.1-rev1' ; 9398 Enterprise Manager; 9401 the service; 9392 older.
   Nakivo: https://H:4443
2. By version, first fixed:
   Veeam Backup & Replication: CVE-2023-27532, logins without a login: 12.0.0.1420 P20230223, 11.0.1.1261 P20230227. CVE-2024-40711, code without a login: everything up to 12.1.2.172.
   Veeam Enterprise Manager: CVE-2024-29849, login as anybody: 12.1.2.172. Nakivo: CVE-2024-48248, file read: 11.0.0.88174.
   knowledge has newer ones. Compare builds, send no exploit: 27532's answer is other people's passwords.
3. Files: shares and NFS exports with .vbk .vib .vbm .vma .nkv: who may read them? List names and sizes, take none.
4. With a login from the user: is the server in the domain it protects (then a domain admin can delete the backups)? Are its console users domain users? Second factor? Does any account have only "restore"? That reads every file.
5. Is one copy unchangeable or offline? Was a restore tried this year? Are the backups encrypted, and where is that password?

Never: delete, change or start jobs, restore anything.

Proof: the build and the fixed build; for files the listing and the right; for set-up the setting.
Fix: update; own network; not in the production domain; a second factor; one copy that can't be changed; encrypted backups.
Do not report: a login page, a version without its CVE.
