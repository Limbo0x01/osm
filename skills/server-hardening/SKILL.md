---
name: server-hardening
description: "Harden a Linux server: host, SSH and nginx or Apache. Use when someone asks to secure or review a VPS, sshd_config, firewall, sudo rights, sysctl or HTTP security headers, and wants the setting that fixes each point."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Hardening a Linux server

Read first, change nothing without the user's yes. Commands in osm's sandbox show the sandbox: for the user's own server, let the user run
them and paste the answer. Order = what really gets servers broken into.

1. What is open
- sudo ss -tulpn   A database, Redis, Docker or an admin page on 0.0.0.0, * or [::] is the first thing to fix: bind it to 127.0.0.1.
- From outside: nmap -Pn -sT -p- HOST. The difference between both lists is the firewall's work.
- sudo ufw status verbose, or sudo nft list ruleset. Wanted: incoming denied by default. Order matters: sudo ufw allow SSHPORT/tcp,
  then sudo ufw default deny incoming, then sudo ufw enable. Docker's published ports go past ufw (cloud-hardening).

2. SSH
- sudo sshd -T   shows what counts. Don't read sshd_config alone: the FIRST value wins, and sshd_config.d/*.conf usually comes first,
  so a line added at the end may do nothing. With Match blocks: sudo sshd -T -C user=NAME,host=x,addr=10.0.0.5
- Wanted: passwordauthentication no, kbdinteractiveauthentication no (else a password may still work through PAM),
  permitrootlogin no (or prohibit-password), permitemptypasswords no, x11forwarding no, allowgroups set.
- Write /etc/ssh/sshd_config.d/00-hardening.conf, then sudo sshd -t, then sudo systemctl reload ssh (sshd on Red Hat).
  Keep the old session open until a second login with a key has worked.
- From outside: nmap -Pn -sT -p22 --script ssh-auth-methods,ssh2-enum-algos HOST
- "Protocol 2" is an obsolete keyword. Another port means fewer log lines, not more safety.

3. Updates
- apt list --upgradable, or dnf updateinfo list --security. ls /var/run/reboot-required: patched, but the old kernel still runs.
- Setting: unattended-upgrades, or dnf-automatic.

4. Accounts and rights
- awk -F: '$3==0' /etc/passwd   only root. getent group sudo wheel docker lxd   docker and lxd are as good as root.
- sudo grep -rn NOPASSWD /etc/sudoers /etc/sudoers.d   name single commands, no wildcards, no editor.
- sudo find / -xdev -type f -perm -4000   then dpkg -S FILE or rpm -qf FILE: a file no package owns is suspicious.
- sudo find /etc -xdev -type f -perm -0002   nothing should come.

5. Services and kernel
- systemd-analyze security   Start with services that face the internet: sudo systemctl edit NAME, add under [Service]
  NoNewPrivileges=yes, PrivateTmp=yes, ProtectSystem=strict, ReadWritePaths=ITS_DATA. Test after each line.
  The score counts missing fences, it shows no hole.
- sysctl kernel.yama.ptrace_scope kernel.kptr_restrict kernel.unprivileged_bpf_disabled fs.protected_symlinks fs.suid_dumpable
  0 is weak, except for suid_dumpable, where 0 is right. Settings: a file in /etc/sysctl.d, then sudo sysctl --system.
- Copied lists break things: ip_forward=0 stops Docker and VPNs, rp_filter=1 stops hosts with two ways out, no squashfs stops snaps.

6. Web server
- curl -s -D - -o /dev/null https://HOST/login   Also an error page and an API answer.
- Session cookie: Secure; HttpOnly; SameSite=Lax. It matters more than all headers.
- Strict-Transport-Security: max-age=31536000. X-Content-Type-Options: nosniff. Private pages: Cache-Control: no-store.
- Content-Security-Policy: nonces, object-src 'none', base-uri 'none', frame-ancestors 'self'. First as -Report-Only. See csp-bypass.
- X-XSS-Protection is outdated: leave it out.
- nginx: one add_header in a location drops all those from above; write "always", or error pages go without. server_tokens off.
  Apache: ServerTokens Prod, Options -Indexes. Versions and ciphers: playbook tls.

Result
- A table: what, where seen (command and line), why it matters here, the setting, how to test it, what may break.
  Groups: this week, this month, good to have. Then "not checked".
- A missing setting is advice, not a break-in. Signs of a real one (an unknown SUID file, key or user): stop, playbook incident-response.

## Also: backups against ransomware
- One copy nobody can change (S3 Object Lock in compliance mode, a locked Azure policy, a hardened repository) or offline; backup admins outside of the domain, with a second factor;
  kept longer than an intruder stays unseen; a restore really tried, domain controllers and DNS first. Backup programs: backup-servers.
