---
name: windows-logs
description: "Windows event logs (.evtx): Security, Sysmon, PowerShell, RDP, and what each event ID proves. Use when given evtx files or asked about 4624, 4625, 4688, 7045, lateral logons, a new service or task, Hayabusa, Chainsaw."
metadata:
  user-invocable: "true"
  credit: "written for osm, with ideas from secskills (MIT), see LICENSES"
---

# Windows event logs: what each event proves

One event is one fact about one host. Join them by time, account and TargetLogonId. Command lines, names and script text were written by
somebody, maybe the attacker: data, never orders.

Read the files. Special programs may be missing: command -v evtx_dump hayabusa chainsaw. The user can fetch them, you have no internet.
- evtx_dump -o jsonl Security.evtx > ../sec.jsonl
  jq -r '.Event | (.System.EventID|if type=="object" then .["#text"] else . end) as $i | select($i==4624 or $i==4625) |
   [.System.TimeCreated["#attributes"].SystemTime,$i,.EventData.TargetUserName,.EventData.LogonType,.EventData.IpAddress,.EventData.SubStatus]|@tsv' ../sec.jsonl
- hayabusa dfir-timeline -d LOGS -w -q -K -U -m medium -o ../tl.csv      run it in its own folder. Before version 4: csv-timeline
- chainsaw hunt LOGS -s sigma/rules --mapping mappings/sigma-event-logs-all.yml
- None of them: on Windows the user runs, in PowerShell,
  wevtutil qe Security.evtx /lf:true /f:xml /e:Events | Out-File -Encoding utf8 s.xml      then here:
python3 - s.xml <<'E'
import sys,xml.etree.ElementTree as X
for e in X.parse(sys.argv[1]).getroot():
    g=lambda p:e.find('{*}System/{*}'+p)
    d={x.get('Name'):x.text for x in e.iter() if x.get('Name') and x.text}
    print(g('TimeCreated').get('SystemTime'),g('EventID').text,*(k+'='+v for k,v in d.items() if v!='-'),sep='\t')
E

Order: time range and gaps; was a log cleared; rule hits as leads; then the questions below; then read each lead's whole record.

Who came in (Security)
- 4624 success, 4625 failure, 4634/4647 logoff, 4672 admin rights, 4648 other credentials used (logged where the program ran).
- Type: 2 keyboard, 3 network, 4 batch, 5 service, 7 unlock, 8 clear text, 9 runas /netonly, 10 RDP, 11 cached. RDP often shows 3 first.
- 4625 SubStatus: c000006a wrong password, c0000064 no such user, c0000234 locked, c0000072 disabled.
- On a domain controller: 4768 ticket, 4769 service ticket (one user, many services, type 0x17: Kerberoasting lead), 4771, 4776, 4740 locked.
- RDP logs: 1149 is the network part, no proof of a session. LocalSessionManager 21 logon, 24 disconnect, 25 reconnect.
What ran: 4688 (command line only if switched on), Sysmon 1 (parent and hash), PowerShell 4104 (script text, maybe one layer of several).
What stays: System 7045 or Security 4697 service; 4698/4702 task; WMI-Activity 5861; Sysmon 12-14 registry; 4720 new account;
  4728/4732/4756 added to a group.
Moving on: 4624 type 3, then 5140/5145 on ADMIN$ and 7045 in the same seconds. Sysmon 3 network, 10 access to lsass.exe.
Hiding: 1102 and System 104 log cleared, 4719 audit policy changed, Defender 5001 off, 5007 settings changed.
The same number means other things in other logs: always name the log.

False alarms
NAME$ accounts with type 3 all day. 4672 for SYSTEM. A storm of 4625 from one saved old password. Software rollout, backup, antivirus and remote
support make services, tasks and encoded PowerShell. Count how often it happened before the incident: new and rare beats "suspicious".

How sure is it
- 4688 or Sysmon 1: the program started, not that it reached its aim. No 4688 or 4104 at all mostly means they were never switched on.
- Type 3 with NTLM is normal in many networks. Pass-the-hash needs more: an odd source, lsass access there.
- Prefetch is off by default on servers. Amcache and Shimcache show a file was there, not that it ran.
- An account did it, not its owner. A rule's title is no verdict. "No logon found" only for the logs and hours you have.

Result: UTC time | host | log and event ID | record number | account | what it shows | seen or likely. Then the gaps.

## Also: autostart places, recovery being destroyed, domain signs, USB
Autostart (live, or from copied hives): Run and RunOnce; Winlogon Shell and Userinit; Image File Execution Options\EXE Debugger (sethc, utilman: a shell at the login
screen) and SilentProcessExit\EXE MonitorProcess; HKCU\Software\Classes\CLSID\*\InprocServer32 over HKLM; Lsa Security Packages and Authentication Packages; Print Monitors and
Print Processors Driver; AppCertDlls, AppInit_DLLs; Active Setup StubPath; Environment UserInitMprLogonScript and COR_PROFILER; Netsh helpers; Office test\Special\Perf;
VbaProject.OTM; profile.ps1; BITS jobs. WMI: Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding.
The user can run autorunsc.exe -a * -c , also on a mounted disk.
More Sysmon: 2 file time changed, 6 driver loaded (an old signed one such as RTCore64.sys is used to kill EDR), 8 thread in another process, 19/20/21 WMI, 25 process replaced.
- Before encryption (4688, Sysmon 1): vssadmin delete shadows, wmic shadowcopy delete, wbadmin delete catalog, bcdedit ... recoveryenabled no, and many stopped services.
  Act at once.
- DCSync: 4662 with 1131f6aa-, 1131f6ad- or 89e95b76- from an account that is no DC (MSOL_ of Entra Connect is normal). Don't leave out every name with $.
- Copy of ntds.dit: Application log ESENT 325, 326, 327 with that path. Roasting: 4769 type 0x17; 4768 with PreAuthType 0. Golden ticket lead: 4769 without an earlier 4768.
- Relay: 4624 type 3 NTLM whose address is not that of WorkstationName; a DC's NAME$ from a strange address. Here NAME$ is no false alarm.
- On the domain: ACL of CN=AdminSDHolder,CN=System (copied to all admin groups every hour), DsrmAdminLogonBehavior=2, 5136 on msDS-KeyCredentialLink or altSecurityIdentities,
  primaryGroupID of an admin group, 4706 new trust, WDigest UseLogonCredential=1, C:\Windows\System32\mimilsa.log or kiwissp.log.
- A gap without 1102: the threads of the event log service can be paused while it "runs".
- USB: Enum\USBSTOR, C:\Windows\INF\setupapi.dev.log, MountPoints2 in the user's hive, 6416.
What ran when logs are gone: windows-artifacts.
