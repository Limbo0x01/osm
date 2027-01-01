---
name: vpn-appliances
description: "VPN gateways and firewalls at the edge: Citrix NetScaler, FortiGate, GlobalProtect, Ivanti, Cisco ASA, SonicWall, F5, Check Point. Use when a login page or cookie shows one: name the product and build, match CVEs, without touching sessions."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# VPN gateways and firewalls

Most break-ins through these are old versions. Your result is usually: product, build, CVE, and whether the affected part is switched on.
A crash cuts off everybody who works from home, so prove by version.

1. Which one? curl -skI https://H/ and the login page
   NetScaler: cookie NSC_..., /vpn/index.html, /logon/LogonPoint/      FortiGate: SVPNCOOKIE, /remote/login
   GlobalProtect: /global-protect/login.esp      Ivanti or Pulse: DSSignInURL, /dana-na/auth/url_default/welcome.cgi
   Cisco ASA: cookie webvpn, /+CSCOE+/logon.html      F5: MRHSession, BIGipServer...; /my.policy, /tmui/login.jsp is the admin page
   SonicWall: /sslvpnLogin.html, /auth.html      Check Point: /sslvpn/Login/Login
2. Which build? They hide it. Look at the date of a fixed file: curl -skI on a script or picture of the login page, Last-Modified and ETag.
   NetScaler: curl -sk https://H/vpn/js/rdx/core/lang/rdx_en.json.gz | file -      gives the build's day.
   Ivanti: /dana-na/nc/nc_gina_ver.txt names it. A day older than the fix = open; a newer one proves nothing by itself.
   Best of all, ask the user for the version from the admin page.
3. Is the admin page reachable from the internet (F5 /tmui/, PAN-OS /php/login.php, FortiGate /login)? That is a finding of its own, and
   many of the CVEs below need it.
4. SSO: /+CSCOE+/saml/sp/metadata, /remote/saml/metadata. Then saml-injection.
5. Is a second factor asked for? Only with an account that the user gave you.

First fixed version (from the makers' CVE records)
- NetScaler: CVE-2023-3519 code: 13.1-49.13, 13.0-91.13. CVE-2023-4966 memory with sessions: 14.1-8.50, 13.1-49.15, 13.0-92.19.
  CVE-2025-5777 the same: 14.1-43.56, 13.1-58.32. CVE-2025-7775 code: 14.1-47.48, 13.1-59.22. 12.1 and 13.0 get no fixes any more.
- FortiOS: CVE-2022-42475: 7.2.3, 7.0.9, 6.4.11. CVE-2023-27997: 7.2.5, 7.0.12, 6.4.13. CVE-2024-21762: 7.4.3, 7.2.7, 7.0.14, 6.4.15 (all
  three SSL VPN). CVE-2024-55591, admin without a login: 7.0.17.
- PAN-OS: CVE-2024-3400, GlobalProtect: 11.1.2-h3, 11.0.4-h1, 10.2.9-h1. Admin page: CVE-2024-0012: 11.2.4-h1, 11.1.5-h1, 11.0.6-h1,
  10.2.12-h2; CVE-2025-0108: 11.2.4-h4, 11.1.6-h1, 10.2.7-h24, 10.1.14-h9. Older branches got hotfixes too: check the advisory.
- Ivanti Connect Secure: CVE-2023-46805 with CVE-2024-21887: all 9.x and 22.x of January 2024. CVE-2025-0282: 22.7R2.5. CVE-2025-22457: 22.7R2.6.
- SonicOS: CVE-2024-53704, takes over sessions: up to 7.1.1-7058, 7.1.2-7019, 8.0.0-8035. F5: CVE-2022-1388: 16.1.2.2, 15.1.5.1, 14.1.4.6, 13.1.5.
- Cisco ASA: CVE-2020-3452: 9.14.1.10, 9.13.1.10, 9.10.1.42, 9.9.2.74, 9.8.4.20. CVE-2025-20362 with 20333: see Cisco's checker.
cve-exploits for what is newer; knowledge tells if CISA lists it.

Never
- The memory leaks and file reads of sessions (CVE-2023-4966, CVE-2025-5777, CVE-2018-13379, CVE-2024-24919): the answer holds other people's
  logins. CVE-2024-3400 writes a file. Overflows crash the box. Guessing passwords: these log in against the company's directory and lock people out.

Proof: the build or its date, the fixed version, the advisory, that the part is on. Patched late? Say that sessions and passwords must be
changed too: a patch doesn't end a stolen session.
Do not report: a VPN login page, the product's name, a CVE without a build.

## Also: IPsec, FortiWeb, Ivanti EPMM, BeyondTrust, captive portal
- IPsec, UDP 500 and 4500, the user runs it: ike-scan -M H (ciphers, groups); ike-scan -M -A -n GROUP --pskcrack=hash.txt H. An answer with a hash in
  aggressive mode is the finding: the shared key can be guessed offline (psk-crack, hashcat 5300 or 5400). Also DES, 3DES, MD5, groups 1, 2, 5.
- FortiWeb: CVE-2025-64446 admin without a login: 8.0.2, 7.6.5, 7.4.10, 7.2.12, 7.0.12. CVE-2025-25257: 7.6.4, 7.4.8, 7.2.11, 7.0.11.
- PAN-OS, captive portal (User-ID Authentication Portal) reachable: CVE-2026-0300: 12.1.7, 11.2.12, 11.1.15, 10.2.18-h6, and hotfixes of older lines.
- Ivanti EPMM (MobileIron): CVE-2026-1281, code without a login. BeyondTrust: CVE-2026-1731, Remote Support up to 25.3.1, Privileged Remote Access up
  to 24.3.4. WatchGuard IKEv2: CVE-2025-9242: 12.11.4, 2025.1.1.
- pfSense, and a config file of any of these in your hands: network-devices.
