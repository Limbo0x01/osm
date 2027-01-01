---
name: device-management
description: "Device management as a target: Intune, Jamf, Workspace ONE. Who can run code on every device, which secrets lie in scripts and profiles. Use when you get such an admin or reader login, a Graph token, or a managed test device."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Device management (MDM)

Its admins run code as SYSTEM or root on every device. So: who are they, and what does the system itself give away?

With a read-only login from the customer
- Who: Intune roles and Global or Intune Administrators (entra-id); Jamf: accounts and API clients with "update scripts" or "update policies". Do they need a second factor and a second person (multi admin approval)?
- Scripts: Graph GET /beta/deviceManagement/deviceManagementScripts/ID , scriptContent is base64; also deviceShellScripts and proactive remediations. Jamf: POST /api/v1/auth/token, then /api/v1/scripts, /JSSResource/policies/id/N. Look for passwords,
  keys, domain join accounts: count and mask.
- Saved secrets: who may read BitLocker keys, FileVault keys, LAPS passwords? Show the right, read none.
- Profiles: Wi-Fi and VPN passwords, certificates with keys that can be exported.
- Is a script, app or policy aimed at everybody, and who can edit what it downloads (a bucket, a share)? That person has all devices.

With an ordinary account and a managed test device
- Can you enrol any private device, and does it then count as "compliant" for the cloud rules (entra-id)? Is the limit of devices per user high?
- What does the device store: C:\ProgramData\Microsoft\IntuneManagementExtension\Logs (scripts with their parameters), /Library/Application Support/JAMF, /var/log/jamf.log. Readable without admin rights?
- Jamf: self sign-up at https://H/enroll open? Distribution points readable without a login?
- macOS: local admin may remove management? Windows: an ordinary user stops the agent?

Versions: an own Jamf or Workspace ONE server: vmware, cve-exploits. Ivanti EPMM: vpn-appliances.

Never: assign, push, wipe, lock, retire. Not even to a test group without leave.
Proof: the right as the API shows it, the script's name and a masked line.
Fix: few admins with a security key, second approval for scripts and wipes, no secrets in scripts, logs of admin actions to the SIEM.
