---
name: network-services
description: "SMB, LDAP, SNMP, NFS, FTP, rsync, RDP, VNC, SMTP and IPMI checks. Use when a port scan shows 21, 25, 111, 161, 389, 445, 623, 873, 2049, 3389 or 5900 and you want to know what opens without a password."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Classic network services

An open port is no finding. The finding is what the service gives to somebody without a login. One small read per service answers that.
Databases, queues and Docker: open-databases. Domain controllers, relay, Kerberos: active-directory. Web pages: recon-triage.

Rules: use nmap with -sT -Pn and the named scripts below, never whole groups like "smb-*", vuln or brute. Every login try counts for
account locks (password-cracking). If a client program is missing, ask the user to install it.

Check (H = host)
- SMB 445: smbclient -N -L //H then smbclient -N //H/SHARE -c ls
  Signing and versions: nmap -sT -Pn -p445 --script smb-protocols,smb2-security-mode H
  Access = files listed in a share other than IPC$. A list of share names alone is little.
- LDAP 389: ldapsearch -x -H ldap://H -s base namingContexts
  then ldapsearch -x -H ldap://H -b "BASE" -s one -z 5 dn
  The first answer is public by design. Access = entries from the second.
- NFS 2049: nmap -sT -Pn -p111,2049 --script nfs-showmount,nfs-ls H
  Access = nfs-ls shows files. An export list may be bound to certain addresses. Mounting needs the user.
- FTP 21: curl -s --max-time 15 --list-only 'ftp://anonymous:a%40b.test@H/'
- rsync 873: rsync --contimeout=5 rsync://H/ then rsync --contimeout=5 --list-only rsync://H/MODULE/
  Module names are no access; "auth failed" means closed.
- SMTP 25: nmap -sT -Pn -p25 --script smtp-commands H
  Open relay: swaks --server H --from a@example.invalid --to YOUR_OWN_BOX --quit-after RCPT
  250 is only a hint, many servers refuse later. Proof is one mail in your own box, if the rules allow sending.
- RDP 3389: nmap -sT -Pn -p3389 --script rdp-ntlm-info,rdp-enum-encryption H
  Gives names, build, and whether login comes before the desktop (NLA). Facts, not access.
- VNC 5900: nmap -sT -Pn -sV -p5900 --script vnc-info H
  Access = security type None. Don't open the screen: a person may be working there.
- SNMP 161/udp: snmpget -v2c -c public -t 2 -r 1 H 1.3.6.1.2.1.1.1.0
  Without snmpget:
  printf '\x30\x26\x02\x01\x01\x04\x06public\xa0\x19\x02\x01\x01\x02\x01\x00\x02\x01\x00\x30\x0e\x30\x0c\x06\x08\x2b\x06\x01\x02\x01\x01\x01\x00\x05\x00' | nc -u -w3 H 161 | strings
  Access = a system description. Silence says nothing: wrong name, filter and closed look alike. Never snmpset.
- IPMI 623/udp: ipmitool -I lanplus -C 0 -H H -U ADMIN -P wrong mc info
  Control: the same with -C 3 must fail. Answer only with -C 0 = any password works for that user.
Ordinary UDP programs get through osm's sandbox; nmap -sU doesn't, the user must run it.

If it is open
1. Count and name what is there: shares, folders, entries. Open one harmless file at most.
2. Is it meant to be public? Mirrors, drivers and release files often are.
3. Can one write? Read the rights in the listing and ask before any upload. Then one small text file, deleted again.
4. Found passwords or keys: api-key-leaks. Don't try them elsewhere without asking.

Proof
- The command, the first lines with private values blacked out, the count, the time, and a control (the same request where it is refused).

Do not report
- Open ports, versions, host names from NTLM, SMB signing or missing NLA in a bug bounty (fine in an internal test).

Fix
- Close it to the network that needs it, switch off anonymous and guest, SNMPv3 with encryption, BMCs in a network of their own,
  change every secret that was readable.

## Also: telnet, DNS, X11, TFTP, WebDAV, debug ports, printers, mail tricks
- Telnet 23, GNU inetutils 1.9.3 to 2.7 (CVE-2026-24061): USER='-f root' telnet -a H is a root shell without a password. A real login: with leave only, id, out.
- SSH banner SSH-2.0-Erlang (also 830, 2022): code without a login, CVE-2025-32433, fixed in OTP 27.3.3, 26.2.5.11, 25.3.2.20. By version.
- FTP: ProFTPD 1.3.5 with mod_copy: "SITE CPFR /etc/passwd" answered with 350 before a login shows it. Stop there; CPTO would copy.
- DNS 53: dig axfr @NS DOMAIN for each name server; many records = transfer open. dig @H example.com with ra in the flags = open resolver.
  dig SRV _ldap._tcp.DOMAIN names the domain controllers.
- X11 6000: nmap -sT -Pn -p6000 --script x11-access H ; xdpyinfo -display H:0 answers = screen and keys are open. Take no picture.
- TFTP 69/udp: nmap --script tftp-enum (the user runs it); then get running-config, startup-config, pxelinux.cfg/default. Never put.
- WebDAV: OPTIONS shows PUT, MOVE, PROPFIND, or a DAV: header. With leave: PUT a harmless .txt, then MOVE with "Destination: http://H/x.php". Delete it.
- Java debug port (often 5005 or 8000): printf 'JDWP-Handshake' | nc -w3 H PORT echoes it = anybody runs code. The echo is enough proof.
- gdbserver: gdb -batch -ex 'target extended-remote H:PORT' -ex 'remote get /etc/hostname /tmp/x'      the same.
- Android debug 5555: adb connect H:5555; adb -s H:5555 shell id; then adb disconnect.
- PHP-FPM 9000 reachable from outside or by ssrf (gopher://): PHP_VALUE lines in the request run code. Lab only.
- Printers 9100, cameras, fax: the playbook office-devices.
- IPMI 2.0 also gives the salted hash of a user's password to whoever names the user (Metasploit ipmi_dumphashes, hashcat -m 7300). With leave.
- SNMP, more than the description: running programs with arguments 1.3.6.1.2.1.25.4.2.1.5 (passwords!), Windows users 1.3.6.1.4.1.77.1.2.25.
  A name that may write = commands on net-snmp (NET-SNMP-EXTEND-MIB). Report it, don't set.
- Windows names without a login: nmap --script http-ntlm-info,smtp-ntlm-info,imap-ntlm-info. A fact for recon, no finding.
- SMTP smuggling: two servers disagree where a mail ends (\n.\n , \r.\r), so a second mail rides in the first and passes SPF. Postfix: postconf
  smtpd_forbid_bare_newline. Test between boxes of your own only.
