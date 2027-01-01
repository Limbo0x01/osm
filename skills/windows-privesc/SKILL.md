---
name: windows-privesc
description: "Windows local privilege escalation to SYSTEM or administrator. Use when whoami shows a plain user, IIS or SQL Server service account: SeImpersonate, weak services, scheduled tasks, AlwaysInstallElevated, unattend files."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Windows: from user to SYSTEM

Mostly one of three: a privilege you hold, something you can write that SYSTEM runs, or a stored password. Kernel bugs come last.
You need a shell there (WinRM, SSH, a web shell) on a host in the scope. Read by hand first: tools like winPEAS are often stopped.

1. whoami /all   and   hostname. In PowerShell the exact build:
   Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' | select ProductName,CurrentBuild,UBR
2. Privileges ("Disabled" counts too: the owner can turn it on)
   - SeImpersonatePrivilege or SeAssignPrimaryTokenPrivilege: usual for IIS and SQL Server accounts, and enough for SYSTEM.
   - SeBackup, SeRestore, SeTakeOwnership: any file. SeDebug: other processes. SeLoadDriver: a driver.
   - Groups: Backup Operators, Server Operators, Print Operators, DnsAdmins, Hyper-V Administrators.
3. Services that run as SYSTEM:
   Get-CimInstance Win32_Service | select Name,StartName,State,PathName
   For each one outside C:\Windows: icacls "C:\PATH\SERVICE.exe"   and the folder; sc.exe sdshow NAME (who may change it);
   Get-Acl HKLM:\SYSTEM\CurrentControlSet\Services\NAME | fl
   You need (F), (M) or (W) for you, Users, Everyone or Authenticated Users. A path without quotes counts only if it has a space AND you
   can write to a folder on the way.
4. Tasks: schtasks /query /fo LIST /v   "Run As User: SYSTEM" and a file that you can write.
5. Installer as SYSTEM: both must be 1:
   reg query HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated   and the same with HKCU
6. Stored passwords: cmdkey /list ; reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" (DefaultPassword);
   C:\Windows\Panther\unattend.xml ; web.config files ; the file (Get-PSReadLineOption).HistorySavePath
   Found one? Try it once, on one account.
7. Programs that only listen on 127.0.0.1: netstat -ano ; then tasklist /fi "PID eq NUMBER"
8. Patches: compare CurrentBuild.UBR with the fixed build in Microsoft's advisory. A missing KB in systeminfo proves nothing: a later
   update contains it.

Ask first
- Changing a service: save sc.exe qc NAME, change, start, prove, put the old binPath back and show it. Restarting one stops its users.
- Tools that use SeImpersonate: the user picks and brings one, built from source they can read.
Never: kernel exploits on a live machine (blue screen), a new admin user, turning Defender off, deleting its definitions or logs, a dump of
LSASS.

Proof
- whoami as SYSTEM, once, written to a folder of your own that you delete again. Where a restart would hurt, the writable path plus "runs as
  SYSTEM" is enough.

Do not report
- From admin to SYSTEM, or a UAC bypass alone: Microsoft does not count UAC as a border.
- An unquoted path under C:\Program Files with normal rights. A writable file that nobody runs. SeImpersonate on a service account, unless
  an attacker can get to that account.

Seen by defenders / fix
- 4688 (new process, a child of a service), 7045 and 4697 only for NEW services; a changed path shows in the registry (4657, Sysmon 13);
  4698 and 4702 for tasks.
- Right ACLs and quotes, gMSA or virtual accounts with few rights, AlwaysInstallElevated off, LAPS, take passwords out of files AND change
  them, updates.

## Also: group policy passwords, service accounts, DLL search
- findstr /S /I cpassword \\DOMAIN\sysvol\DOMAIN\Policies\*.xml      every domain user can read it, and the key is public: gpp-decrypt VALUE.
  Also C:\Windows\Panther and C:\Windows\System32\sysprep for unattend.xml.
- LOCAL SERVICE or NETWORK SERVICE without SeImpersonate: FullPowers gets the normal rights of that account back, then the SeImpersonate way applies.
- SeImpersonate, which tool: JuicyPotato ends at Windows 10 1809 and Server 2019; PrintSpoofer needs the spooler; RoguePotato needs port 135 on a
  machine of yours; GodPotato needs neither. The user brings them.
- SeManageVolumePrivilege = raw access to the disk, past file rights. Public tools change the rights of all of C: report it, or ask first.
- DLL by name: a SYSTEM service or task asks for a library that isn't there (Procmon: NAME NOT FOUND) in a folder you can write (icacls). A fixed path in
  a folder only admins write is no finding.
