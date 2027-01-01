---
name: industrial
description: "Industrial control systems (ICS, OT, SCADA, PLC): Modbus, S7, EtherNet/IP, DNP3, BACnet, OPC UA. Use when a plant, building control or port 102, 502, 4840, 20000, 44818 or 47808 is in scope, before any packet."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Industrial systems

Behind these ports are motors, valves and heat. Most of these protocols have no login by design, so "no password" is not the finding. WHO
can reach them is. A wrong packet, sometimes a normal scan, can stop a machine or hurt somebody.

Stop first. Send nothing to a controller until the user says yes to all of these:
- The written scope names these devices. A general network scope doesn't include them.
- The plant's own engineer is there or on the phone, with a time window.
- It is no safety controller. Those need an agreement of their own, also for reading.
No such agreement: only steps 1 to 3.

1. Papers: network plan, firewall rules, device list, remote access and who uses it.
2. A capture, made by the plant on a mirror port. osm reads it:
   tshark -r ot.pcap -q -z conv,ip
   tshark -r ot.pcap -Y 'modbus || s7comm || enip || cip || dnp3 || opcua || bacapp || pn_dcp || goose'
   Writes: tshark -r ot.pcap -Y 'modbus.func_code in {5,6,15,16,22,23}' -T fields -e ip.src -e ip.dst -e modbus.func_code
   Who commands whom? Does anything come from the office network or the internet?
3. The border: data servers, operator web pages, VPN, VNC and remote desktop between office and plant. Test these like normal IT, gently.
4. Separation: from the office network, one TCP connect to one agreed device: nc -z -w3 H 502. It answers = the finding.
5. Identity, one device, one question, best on a test bench:
   - Modbus: printf '\x00\x01\x00\x00\x00\x05\x01\x2b\x0e\x01\x00' | nc -w3 H 502 | xxd
     Maker and model in text, or an error (0xab): it is Modbus either way.
   - Siemens: nmap -sT -Pn -n -p102 --script s7-info H     Rockwell: nmap -sT -Pn -n -p44818 --script enip-info H
   - OPC UA: the user lists the endpoints with UaExpert. Security "None" together with "Anonymous" = open. The list itself is public.
   - BACnet is UDP: the user runs nmap's bacnet-info with -sU.

Never, not even "and put it back"
- Modbus functions 5, 6, 15, 16, 22, 23 (write), 8 (diagnostics), 90 (Schneider).
- S7 start, stop, download. CIP stop, reset, set attribute, tag writes. DNP3 operate and restart. BACnet WriteProperty and
  ReinitializeDevice. OPC UA Write and Call. Firmware. Operating mode.
- nmap -sV, -A, -O, -T4, script groups, sweeps over a range, fuzzing, guessing logins.
Writing is proven from the protocol: no login exists, and the path is open. Nobody needs the valve to move.

What answers mean
- Silence: filtered, busy, or a device that takes only one connection. Don't repeat it.
- One address answering for many units is a gateway. Port 102 has other uses. Perfect answers on every port: a decoy (Conpot).

Proof
- From where, through what, to which device (the plant's own number), time, one identity answer. Ask whether names and values are secret.

Found open on the internet in a bug bounty
- Stop after the identity, or before it. Tell the user to report at once. If nobody answers: the national CERT.

Do not report
- "Modbus has no encryption" for a separated network. Old firmware without a path to it, as critical.

Fix
- Zones with firewalls (IEC 62443, NIST SP 800-82), a buffer network for data servers, remote access through a jump host with a second
  factor, a list of who may command, filters that let only reads through, the key switch in Run, and an alarm for new senders.

## Also: PROFINET, captures, a plant after a break-in
- Never: PROFINET DCP Set (name, address, factory reset); it cuts a device off. Identify only reads, in the same network segment.
- Suricata: modbus: access write; modbus: function 8;  S7: byte 17 of the payload 0x29 stop, 0x1a download. DNP3: byte 12 0x0d cold restart. Every new sender is a lead.
- Incident: no controller is switched off. Plant staff decide. Cut the link between office and plant, operators to manual, check the safety system, compare the running program
  with an offline copy before any restore.
