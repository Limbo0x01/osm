---
name: lateral-movement
description: "Lateral movement and pivoting inside an internal network. Use when you hold a password, NT hash, ticket or SSH key and want to know which other hosts it opens, or need a tunnel or SOCKS proxy to an inner subnet."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# From one host to the next

One login, one host, one harmless command. Every host must be in the scope. A new subnet is new scope: ask, the user adds it with /scope.
To find a login: active-directory, windows-privesc, linux-privesc, password-cracking. Services by port: network-services.

1. What do you hold, and where did it come from? A domain or a local account? The wrong choice looks like a wrong password and counts
   toward the lockout.
2. Try ONE host:
   nxc smb HOST -u U -p P            domain account; -H NTHASH instead of -p for a hash
   nxc smb HOST -u U -H NTHASH --local-auth      local account
   nxc winrm HOST -u U -p P ; nxc rdp HOST -u U -p P ; nxc mssql HOST -u U -p P ; ssh -i KEY U@HOST id
3. (Pwn3d!) on smb = admin there; on winrm or ssh it only says the login gives a shell. Then whoami and hostname, once:
   nxc smb HOST -u U -p P -x "whoami & hostname"
   nxc winrm HOST -u U -p P -x whoami
   nxc mssql HOST -u U -p P -q "SELECT SYSTEM_USER, IS_SRVROLEMEMBER('sysadmin')"
4. With a Kerberos ticket, and the full name, not the address:
   export KRB5CCNAME=/PATH/U.ccache ; nxc smb HOST.DOMAIN -k --use-kcache
   From a hash or key: getTGT.py DOMAIN/U -hashes :NTHASH -dc-ip DC   or   -aesKey KEY
5. The same local admin hash on two or three agreed hosts is the finding (no LAPS). Don't sweep the network.

What it leaves: psexec.py a service and a file; nxc -x (WMI) a short output file; atexec a scheduled task; WinRM and SSH only logs.
Take the last ones if you can. Remove what you left and say so.

Answers
- STATUS_LOGON_FAILURE: wrong. STATUS_ACCESS_DENIED after a good login: valid, no admin. Local admins are also cut down over the
  network by UAC, so this is normal for them.
- Hash 31d6cfe0d16ae931b73c59d7e0c089c0 is the EMPTY password, often a disabled account: no reuse.
- KDC_ERR_S_PRINCIPAL_UNKNOWN: wrong host name.

Pivot (the jump host and the inner hosts must be in the scope). In osm every command has its own network, so open the tunnel and use it in
ONE command:
- One port: ssh -i KEY -f -N -L 127.0.0.1:8080:INNER:80 U@JUMP && curl -si http://127.0.0.1:8080/
- Many: put these two lines in proxy.conf: [ProxyList] and socks5 127.0.0.1 1080 , then
  ssh -i KEY -f -N -D 127.0.0.1:1080 U@JUMP && proxychains4 -q -f proxy.conf nxc smb INNER -u U -p P
- Through SOCKS only TCP connect works: nmap -sT -Pn -n -p 445,3389 INNER. All ports open or all closed: you see the proxy, not the host.
  Believe a real answer of the service.
- Outside osm, by the user: chisel in reverse mode and ligolo-ng. They need a listener the foothold can reach; ligolo also a tun device.
- Windows: netsh interface portproxy needs admin and survives a reboot: write it down, delete it.

Ask first: turning on xp_cmdshell, any tunnel, an RDP login (it can push a user out; nxc smb HOST ... --qwinsta shows who is on).
Never: dump LSASS or the SAM of many hosts, take over somebody's session or SSH agent, try one wrong hash on the whole network.

Proof: whoami and hostname as the other user on one host, with time and your address, so the client finds it in the logs.
Do not report: an admin can run commands. Ports 445 or 5985 open inside, alone.

Seen by defenders / fix
- 4624 type 3 (type 10 for RDP), 4648, one source to many hosts; new service 7045 (System) and 4697 (Security); task 4698;
  children of WmiPrvSE.exe or wsmprovhost.exe.
- LAPS, no network login for local accounts, admin tiers, Protected Users, a firewall between workstations, AllowTcpForwarding no.

## Also: reading the answer
- nxc winrm with (Pwn3d!) only says that commands run; members of Remote Management Users get that too. whoami /groups settles it.
