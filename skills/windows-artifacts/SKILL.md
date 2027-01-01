---
name: windows-artifacts
description: "Windows disk evidence without event logs: what ran, what was opened, browsed, downloaded or deleted. Use when given Prefetch, Amcache, registry hives, $MFT, SRUDB.dat, shortcuts or a browser's History file."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Windows traces on disk: what each one proves

Work on copies, and take the .LOG1, .LOG2, -wal and -journal files with them: the newest entries may only be there. Eric Zimmerman's programs run on Windows or with .NET (the user has them); regipy or python-registry read hives here.

What ran
- Prefetch (C:\Windows\Prefetch\*.pf): PECmd -d DIR --csv OUT. It ran; the last 8 times, and files it loaded. Off on most servers.
- BAM (SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\SID): last run, by user, some days back.
- UserAssist (NTUSER.DAT, names in ROT13): started from the desktop, count and last time.
- Amcache.hve: AmcacheParser -f F -i --csv OUT: path and SHA-1. The file was there; no proof that it ran. ShimCache (AppCompatCacheParser): the same, in order, its time is the file's own.
- SRUDB.dat with the SOFTWARE hive (SrumECmd): bytes sent and received per program and hour, 30 to 60 days. Best trace of data going out.

What a person opened
- Shortcuts in Recent (LECmd) and jump lists (JLECmd): file, drive's serial number, computer. ShellBags (SBECmd): folders looked at in the Explorer, also on sticks and shares that are gone. cmd and PowerShell leave none.
- PowerShell: ConsoleHost_history.txt under AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine.
- Office: trusted documents and recent files in NTUSER.DAT. RDP out: Terminal Server Client\Servers.

Files
- $MFT (MFTECmd -f): two sets of times. $SI can be changed by programs, $FN hardly: $SI older than $FN, or with zeros after the dot, is a lead for a changed time.
- $J, the change journal: made, renamed, deleted, some days. $Recycle.Bin\SID\$I...: old path and time of deletion (RBCmd). Zone.Identifier: where a download came from.

Browser
- Chrome and Edge History is SQLite: sqlite3 H "select datetime(last_visit_time/1000000-11644473600,'unixepoch'),url from urls order by 1"      downloads with target_path and tab_url; keyword_search_terms. Firefox places.sqlite: microseconds since 1970.

Write for each: time in UTC, the trace, what it proves (ran, was there, was opened), which user. Two different traces for the sentence that matters. Cleaners and Windows itself delete these: absence proves nothing.
Logs: windows-logs. Memory: ctf-forensics. What stays: the list in windows-logs.
