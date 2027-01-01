---
name: office-devices
description: "Printers, multifunction devices, IP cameras and recorders on a network. Use when 9100, 515, 631, 554 or 37777 is open, or a page shows Xerox, HP, Ricoh, Canon, Axis, Hikvision or Dahua."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Printers and cameras

They sit in the inner network with first passwords, and keep a domain login for scanning and address books. Raw bytes to a printer come out as paper: tell the user before.

Printers
1. What: http page, SNMP description, 631 (IPP), 9100 (raw).
2. Is its web page open, or does the maker's first password work (one documented pair, once)? Then look, don't change: scan to mail, scan to folder, LDAP address book: which account do they use?
3. Pass-back, with leave: in the LDAP or SMB settings only the server is changed to your own, the stored password stays, "test" sends it to you. Write down the old value and put it back. The finding is which rights that
   account has in the domain. Xerox VersaLink: CVE-2024-12510.
4. PJL on 9100: printf '\033%%-12345X@PJL INFO ID\r\n\033%%-12345X' | nc -w3 H 9100      an answer = open. @PJL FSDIRLIST NAME="0:\" ENTRY=1 COUNT=50 lists files, with the same wrapping. Read names; stored jobs are
   other people's papers.
5. Jobs of others visible or to fetch without a login?

Cameras and recorders
1. Find: RTSP 554, ONVIF (SOAP GetDeviceInformation to /onvif/device_service), 37777 Dahua, 8000 Hikvision.
2. Without a login: Axis /axis-cgi/param.cgi?action=list , Hikvision /ISAPI/System/deviceInfo , Dahua /cgi-bin/magicBox.cgi?action=getSystemInfo . ffprobe -rtsp_transport tcp rtsp://H/      a stream that opens is the finding.
3. Version against CVEs (knowledge). Cameras and recorders rarely get updates.
Save no picture of people: the stream's format and size from ffprobe is the proof.

Never: print, factory reset, turn a camera, switch recording off, firmware.

Proof: the request without a login and a fact only the device knows (serial number masked).
Do not report: an open 9100 with no answer, a login page.
Fix: a network of their own without a way into the rest, own low-right account per device for scanning, page and PJL closed, updates, first passwords changed.
