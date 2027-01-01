---
name: linux-privesc
description: "Linux privesc from a shell as www-data or a normal user to root. Use when id is not 0 and you check sudo -l, SUID files, capabilities, cron jobs, systemd timers, writable scripts or a kernel CVE."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Linux: from user to root

Order: sudo, SUID and capabilities, what root runs by itself, secrets, then versions. A setting is a better finding than an exploit.

1. id; hostname; uname -r; cat /etc/os-release; sudo -n -l
   Groups docker, lxd, disk = root in practice; adm reads logs. In a container (ls /.dockerenv)? container-escape.
2. sudo rules: an editor, pager or interpreter (GTFOBins lists the way out), a script you can write, a wildcard, env_keep with LD_PRELOAD,
   SETENV. (ALL, !root) is broken before sudo 1.8.28.
3. SUID: find / -xdev -perm -4000 -type f -exec ls -l {} + 2>/dev/null
   su, sudo, passwd, mount, chsh, newgrp are normal. Look at the strange one: strings FILE shows programs called without a full path.
   bash needs -p to keep the rights.
4. Capabilities: getcap -r / 2>/dev/null   cap_setuid, cap_dac_override, cap_dac_read_search, cap_sys_admin, cap_sys_ptrace,
   cap_sys_module matter. cap_net_raw on ping is normal.
5. What root runs: cat /etc/crontab; ls -l /etc/cron.*; systemctl list-timers --all; systemctl cat UNIT
   Can you write the script, its folder, or a folder in its PATH? Is there a tar or rsync with * in a folder you can write?
6. Other writable places: find /etc /opt /usr/local /srv -xdev -writable ! -type l 2>/dev/null
7. Secrets: .env and config files of the web app, shell histories, backups, readable keys in /home/*/.ssh. Local services: ss -ltnp.
   Found a password? Try it once, for one account.
8. Versions: sudo -V | head -1
   - CVE-2025-32463 (sudo --chroot): 1.9.14 to 1.9.17, needs no rule. Fixed in 1.9.17p1.
   - CVE-2025-32462 (sudo --host): 1.8.8 to 1.9.17, only if a rule names another host.
   - CVE-2021-3156: 1.8.2 to 1.8.31p2, 1.9.0 to 1.9.5p1. Harmless test as a normal user: sudoedit -s /
     an answer that begins "sudoedit:" = open, "usage:" = fixed.
   - CVE-2021-4034 (PwnKit): pkexec with SUID, every version before the patches of January 2022. Ask the package.
   - CVE-2023-4911 (Looney Tunables): glibc 2.34 to 2.38. Ubuntu kernels, CVE-2023-2640: before 6.2.0-26, 5.4.0-155.
   - Kernel CVE-2024-1086 (nf_tables): 3.15 to 6.7, needs user namespaces for everybody.
   - Kernel CVE-2026-31431 (Copy Fail, algif_aead), since 4.14: fixed in 5.10.254, 5.15.204, 6.1.170, 6.6.137 and newer series.
   - Kernel CVE-2022-0847 (Dirty Pipe), since 5.8: fixed in 5.10.102, 5.15.25, 5.16.11.
   Distributions fix without a new number, so ask the package:
   zcat /usr/share/doc/sudo/changelog.Debian.gz | grep CVE   or   rpm -q --changelog sudo | grep CVE ; for kernels the vendor's page.

Ask first: writing to a script that root runs (keep a copy, put it back), any exploit program. Read its source before.
Never: a kernel exploit on a live machine (crash; Copy Fail and Dirty Pipe change system files in memory for everybody), editing
/etc/passwd or sudoers, a SUID shell in /tmp, your key in root's authorized_keys.

Proof
- id as root, once, through the weak setting, and the line that allows it. For a kernel bug: version, package state and the advisory.
  Run the exploit only on a copy of the machine.

Do not report
- Root can do things root may do. A docker group member, unless it is the web app or somebody who should not be. A CVE from a version alone.
  A cron job that runs as your own user. A SUID file on a nosuid mount. Root inside a container.

Seen by defenders / fix
- sudo lines in auth.log or the journal (also refused ones), auditd for programs that run with euid 0 and a user's auid, changes in
  /etc/cron*, sudoers.d and unit files.
- sudo rules with exact commands, no wildcards or editors; remove SUID and capabilities; scripts and their folders owned by root; nosuid on
  /tmp and /home; patch, and reboot after a kernel patch.

## Also: D-Bus, NFS, Kerberos files, agents, loader paths, newer bugs
- D-Bus: busctl list, busctl tree SVC, busctl introspect SVC /PATH. A root service whose method takes a string, without a polkit check, and that the
  policy in /usr/share/dbus-1/system.d or /etc/dbus-1/system.d opens to everybody. Seen in logiops, dde-api-proxy, yggdrasil.
- /etc/exports with no_root_squash: root on a client is root in the share, so a setuid file put there works on the server. Without it the client's
  uid is still believed: nfs-ls 'nfs://H/EXPORT/?uid=1001&gid=1001' needs no mount and no root.
- Kerberos: env KRB5CCNAME, /tmp/krb5cc_*, readable *.keytab (klist -k FILE). Another user's file is the finding.
- SSH agents: find /run/user /tmp -type s -name 'agent.*' ; SSH_AUTH_SOCK=PATH ssh-add -l      shows keys that can be used while the session lives.
- Loader: readelf -d BIN | grep -E 'R(UN)?PATH' of programs root runs: a writable or relative folder? Also /etc/ld.so.conf.d, /etc/ld.so.preload,
  and units that set LD_LIBRARY_PATH.
- sudoedit rule and sudo 1.8.0 to 1.9.12p1 (CVE-2023-22809): SUDO_EDITOR="cat -- /etc/sudoers" sudoedit /ALLOWED/FILE opens the other file too.
- VMware guests with service discovery on (CVE-2025-41244): root runs a program with -v because its path looks like a known service, also from /tmp.
  Check: grep -F '\S' /usr/lib/vmware-tools/services/plugins/serviceDiscovery/get-versions.sh
- CVE-2026-46333 (kernel, spring 2026): an ending setuid program's open files can be taken. Compare with the distribution's advisory.
- linpeas.sh sends the host name to its makers' site, and with -a also system and package data. Always add -n.
