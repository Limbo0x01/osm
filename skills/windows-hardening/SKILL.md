---
name: windows-hardening
description: "Check a Windows machine's protection: what really runs (Credential Guard, LSA protection, SMB signing, NTLM), not only what is set. Use when asked to review or harden a Windows client or server, or given its settings export."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Is this Windows machine protected?

Read what runs, not only what is set: a setting without its hardware or edition does nothing. The user runs these in PowerShell as administrator and gives you the output. Propose changes, make none.

Logins in memory
- Get-CimInstance Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard      VirtualizationBasedSecurityStatus 2 = runs. SecurityServicesRunning: 1 Credential Guard, 2 memory integrity.
- HKLM\SYSTEM\CurrentControlSet\Control\Lsa RunAsPPL 1 or 2. ...\SecurityProviders\WDigest UseLogonCredential must not be 1. Cached logins (CachedLogonsCount) few.
- Local admin: same password everywhere? Windows LAPS: Get-LapsAADPassword or Get-LapsADPassword, run by someone who may.

Network
- Get-SmbServerConfiguration | select RequireSecuritySignature,EnableSMB1Protocol ; Get-SmbClientConfiguration | select RequireSecuritySignature
- Lsa LmCompatibilityLevel 5. LLMNR (EnableMulticast 0) and NetBIOS off. On a DC: LDAP signing and channel binding.
- Firewall on for all three profiles: Get-NetFirewallProfile. Inbound rules for SMB, RDP and WinRM from clients to clients: closed. RDP with NLA.

Programs
- Defender: Get-MpComputerStatus (RealTimeProtectionEnabled, IsTamperProtected, age of signatures); Get-MpPreference: exclusions (a folder everybody can write?), attack surface rules (1 = block, 2 = only log).
- App control: Get-AppLockerPolicy -Effective -Xml, or WDAC. AppLocker in "audit" blocks nothing. PowerShell 2 removed. Blocklist of bad drivers: ...\Control\CI\Config VulnerableDriverBlocklistEnable.
- Macros from the internet blocked, Office update channel, patches: Get-HotFix, newest month?

Start and disk: Confirm-SecureBootUEFI ; manage-bde -status (protectors: TPM alone on a laptop, or with a PIN?).

Logs: auditpol /get /category:* (process creation, logon, with the command line: ProcessCreationIncludeCmdLine_Enabled), script block logging, size of the Security log, sent somewhere else?

A program's own protections: dumpbin /headers /loadconfig F.exe : high entropy ASLR, DEP, CFG with a function count above 0. System-wide CFG does nothing for a program built without it.

Result: setting | now | should be | which attack it stops | what may break. Order: what gives logins away, then what lets one machine reach the next. Signing and NTLM changes break old devices: log first, then enforce.
Don't copy a benchmark's 400 lines. Ways up on the machine itself: windows-privesc.
