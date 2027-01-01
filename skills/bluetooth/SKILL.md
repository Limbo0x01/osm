---
name: bluetooth
description: "Bluetooth and BLE device testing: locks, wearables, sensors, GATT, pairing. Use when a device talks Bluetooth, or you have its app, a btsnoop_hci.log or a BLE capture."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Bluetooth

osm's sandbox has no radio. You do the app and the recordings; for the air you give the user commands. Only devices that are theirs: a scan
shows the neighbours' too, leave those alone.

1. The app first: it knows what each value means (android for unpacking).
   rg -n 'writeCharacteristic|readCharacteristic|setCharacteristicNotification|createBond|BluetoothGattService|UUID\.fromString' DIR
   Look for: fixed keys, a PIN compared in the app only, the command for "open", a check that only the app does.
2. Ask for a recording: Android, developer options, "Bluetooth HCI snoop log", switch Bluetooth off and on, use the device once, then adb bugreport
   (the file btsnoop_hci.log is in it).
   tshark -r btsnoop_hci.log -Y btatt -T fields -e frame.number -e btatt.opcode -e btatt.handle -e btatt.value
   0x52 and 0x12 are writes, 0x1b a notification. Do the same action twice: if the bytes are the same, it can probably be replayed.
   Was it paired? -Y btsmp . No such lines and still commands: nothing is encrypted on that level.
3. The user looks at the device: bluetoothctl, then
   scan le ; connect MAC ; menu gatt ; list-attributes ; select-attribute UUID ; read ; notify on       or the app nRF Connect.
4. Each value, without pairing: readable? writable? Error 0x05 or 0x0f = it asks for a login or encryption, good.
5. Replay: one harmless command (light, beep) from a second phone that was never paired. Works = anybody near can do it. Then, with the owner's OK,
   the one that matters (the lock).
6. Pairing: no question at all ("Just Works") = no protection against somebody in between. Old pairing (LE Legacy) in a capture: crackle -i F.pcap
   finds the key. With LE Secure Connections that doesn't work.
7. Updates over the air: signed? (firmware) Is the name or MAC fixed, so that people can be followed?

Old Bluetooth (not BLE), by version
- CVE-2023-45866: a fake keyboard pairs without a question (BlueZ, Android, Apple before the patches of December 2023).
- CVE-2019-9506 (KNOB): a key of one byte; fixed by system updates since August 2019. bluetoothctl info MAC lists the services; a serial port
  (1101) without pairing is worth a look.

Never: jamming, scanning strangers, writing random values to medical devices, cars or locks in use: some writes brick the device.

Proof: handle or UUID, the bytes, what the device did, and that the sender wasn't paired. A video helps.
Do not report: a device that can be seen, a readable battery level or name, "Just Works" on a device without a secret or a command.
Fix: LE Secure Connections with a number to compare, rights on each characteristic, and a check in the app's protocol (a fresh challenge signed
with a key for each device), because the phone's pairing serves every app on it.
