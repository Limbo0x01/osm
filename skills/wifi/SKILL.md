---
name: wifi
description: "Wi-Fi testing and reading a local network capture. Use for WPA2, WPA3, handshakes, guest Wi-Fi, WPS, rogue access points, or a pcap from an office LAN with LLMNR, DHCPv6, DTP or ARP traffic."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Wi-Fi and the local network

osm has no radio and no raw packets. A person records on the spot, osm reads the file and cracks. So plan the steps for the user, and ask
for the capture file.

Agree first: network names and BSSIDs, place, time, and whether clients may be disconnected. Neighbours' networks are always in the air.

The user, with an adapter in monitor mode
1. Listen only:  airmon-ng check kill; airmon-ng start wlan0; airodump-ng --band abg -w survey wlan0mon
   (this cuts the machine's own Wi-Fi; the new interface may still be called wlan0)
2. One network:  airodump-ng -c CHANNEL --bssid BSSID -w cap wlan0mon     and wait until a device joins.
   Only if agreed, for one own test device:  aireplay-ng --deauth 1 -a BSSID -c CLIENT wlan0mon     Never without -c.
3. Newer hcxdumptool sends by itself and attacks everything near: only with a filter (--bpf=FILE) for the agreed BSSID.
4. WPS:  wash -i wlan0mon     on and not locked is a finding. No PIN guessing.
5. Guest network: join it and try one agreed inside host and another guest's device. Often the most useful test.

osm, with the file
- Protection of management frames:
  tshark -r cap-01.cap -Y 'wlan.fc.type_subtype==8' -T fields -e wlan.ssid -e wlan.rsn.capabilities.mfpc -e wlan.rsn.capabilities.mfpr
  0 0 = off, 1 0 = optional, 1 1 = required.
- Crack WPA2:  hcxpcapngtool -o h.22000 cap-01.cap     then  hashcat -m 22000 h.22000 words.txt     (password-cracking)
  No output file = no usable handshake, not "safe". Passphrases have at least 8 characters.

What the kind means
- WPA2 with one password: as strong as that password. Everybody who ever had it can come back.
- WPA3 (SAE): a recorded handshake can't be cracked. WPA2 and WPA3 together with one password: as weak as WPA2.
- Enterprise: do devices check the server's certificate and name? Read the managed profile first. A test access point only for a test
  device and a test account.

Capture of a wired network
The user: tcpdump -i eth0 -nn -w in.pcap     15 to 30 minutes. On a switch it holds own traffic plus broadcasts, and that is enough.
osm: tshark -r in.pcap -q -z io,phs     then
  tshark -r in.pcap -Y 'llmnr || nbns || dhcpv6 || icmpv6.type==134 || dtp || cdp || stp || hsrp || vrrp || ospf || eigrp'
- LLMNR, NBT-NS: Windows asks everybody for names; an attacker there can answer and catch logins.
- DHCPv6 requests and no answer: somebody could offer a false DNS server.
- DTP: the port may turn into a trunk to other VLANs. STP, CDP: the switch trusts user ports.
- HSRP, VRRP, OSPF, EIGRP without a strong key: the gateway could be taken over.
Seeing the question is enough for a report: "possible", with the line. responder -I eth0 -A also only listens. Real poisoning, ARP
spoofing and relay stop other people's work: only with written agreement and one named test machine (active-directory for relay).

Proof
- Name, BSSID, channel, method, time to crack, one join with an agreed device. Never other people's traffic.

Do not report
- Visible or hidden names, WPA2 itself, no MAC filter, KRACK without a tested device. In a bug bounty: nearly nothing of this page.

Fix
- WPA3 or 16 random characters, management frames protected, WPS off, guests separated, EAP-TLS with a fixed server name.
  LLMNR and NBT-NS off, DHCP snooping, ARP inspection, RA guard, fixed access ports.

## Also: company logins, mitm6
- Company Wi-Fi, your own test account and device: eaphammer with a false certificate. Does the device warn, or send the login? In the profile: server name
  empty, no fixed CA, or the user may accept a new one = open. tshark -r F -Y 'eap.type==1' -T fields -e eap.identity shows names sent in clear.
- mitm6 works because Windows asks for IPv6 settings. Fix: DHCPv6 and RA guard, WPAD off, LDAP signing and channel binding. Not: switch IPv6 off.
