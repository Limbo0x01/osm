---
name: voip
description: "VoIP and SIP testing: PBX, Asterisk, FreePBX, IP phones, calls in a capture. Use when a scope has port 5060, 5061 or 5038, a phone system, or a pcap with SIP and RTP."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Phone systems

Mistakes here cost money (calls abroad) and make phones ring at night. No call, no password guessing without the user's OK and a number of theirs.

1. Is it SIP? sipvicious_svmap H (UDP) or by hand, which rings nothing:
   printf 'OPTIONS sip:H SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK1;rport\r\nFrom: <sip:a@H>;tag=1\r\nTo: <sip:H>\r\nCall-ID: 1@a\r\nCSeq: 1 OPTIONS\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n' | nc -u -w3 H 5060
   Server: or User-Agent: names the product, Allow: the methods. No answer may mean it only speaks TCP or TLS (5061).
2. What else is open? FreePBX or other admin page (80, 443), Asterisk manager 5038, TFTP 69 and /provisioning/ (phone settings with passwords,
   named by the phone's MAC address), phones' own web pages.
3. Extensions: does REGISTER for a number that exists answer otherwise (401 or 407) than for one that doesn't (404)? Compare one known number
   and one surely wrong. A list: sipvicious_svwar -m REGISTER -e100-120 H. Use REGISTER, not INVITE: INVITE rings.
4. Calls without a login: with the user's OK, one INVITE to the user's own phone. 401, 407 or 403 is right. 100, 180 or 183 means it is being
   put through: hang up with CANCEL. Calls to the outside that way = toll fraud, the worst finding here.
5. Encryption: SIP on TLS, sound as SRTP (RTP/SAVP and a=crypto in the SDP)? Plain SIP through the internet can be heard.
6. Same password as the number (100/100)? That is guessing: only if allowed, one try for each, watch for fail2ban.

From a capture (packet-capture has the basics)
- tshark -r F -Y sip -T fields -e frame.time -e ip.src -e ip.dst -e sip.Method -e sip.Status-Code -e sip.from.user -e sip.to.user
- Logins: Authorization lines are a hash. sipdump or a hand-made line for hashcat -m 11400 : password-cracking, only the test account.
- Sound: tshark -r F -q -z rtp,streams . Wireshark plays it (Telephony, RTP). Listening to real calls can be a crime: only test calls.
- Signs of misuse: many REGISTER with 401 from one address, then 200; calls at night to dear countries; User-Agent friendly-scanner.

The admin page is a web application: default logins if allowed, version (FreePBX and its modules, cve-exploits), command-injection, file-inclusion.

Never: floods, sipvicious_svcrack against all extensions, ending other people's calls, sending sound into them.

Proof: the SIP request and answer. For calls: the log of the one test call and its time. For settings files: the path and masked lines.
Do not report: an open port 5060, a Server header, numbers that are in the phone book.
Fix: no calls for guests (Asterisk: no anonymous endpoint, allowguest=no in old chan_sip), the same answer for every number, long random passwords,
a limit for calls abroad, TLS with SRTP, administration in an own network.

## Also: digest from the phone, audio of others
- Your own test phone: call it, let it hang up, answer its BYE with 407: some phones then send a hash of their password (sippts leak, hashcat -m 11400).
- RTP bleed: packets to the server's media ports bring back audio of another call (sippts rtpbleed). Test calls of your own only.
