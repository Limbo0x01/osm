---
name: firmware
description: "Firmware and IoT device testing: routers, cameras, smart home. Use when you have a .bin, .img or update file to unpack, look for hard-coded keys in, or emulate, or a device with UART or an update function."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Firmware and IoT devices

The image holds what the maker forgot: keys that are the same in every device, hidden accounts, web programs that pass input to a shell.
Most of it is found on disk, without the device. Binaries: rea. The phone app: android, ios. Its cloud: idor.

1. Get it: the maker's download page, the update request of your own device, or the chip (user). Note sha256sum.
2. Look: file FW; binwalk FW; binwalk -E FW
   Even high entropy and no known parts = encrypted or packed. An older release is often open and holds the key or the decryptor.
3. Unpack in a new folder, never as root: binwalk -e FW, or unblob -e out FW
   A single file system: unsquashfs -d root PART; UBI and JFFS2 need ubireader or jefferson.
   Images are hostile input: binwalk up to 2.3.3 can be made to write outside its folder (CVE-2022-4510). Use 2.3.4 or newer.
4. What runs: root/etc/inittab, root/etc/init.d, the web server and its cgi folder. Which programs listen, on which address?
5. Secrets: grep -rIlE 'BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY|AKIA[0-9A-Z]{16}|passw|secret|token' root
   also root/etc/shadow (password-cracking) and strings -n 8 on the maker's own programs.
   Ask of each: the same in every device? Then it is serious. Set at first start? Fine. A public key or CA certificate? No secret.
6. The maker's own code: cgi and services that build a command from input (command-injection), pages without a login check,
   hidden accounts, debug pages. Old kernels and libraries come last.
7. Run one program: file root/bin/busybox tells the processor, then
   qemu-mipsel-static -L root root/usr/sbin/PROGRAM     (or qemu-mips-static, qemu-arm-static, qemu-aarch64-static)
   It often stops because settings memory (NVRAM), devices or interface names are missing. FirmAE runs whole images: outside the sandbox.
   A bug in emulation is a lead until it works on a device.
8. The update, read in the code first:
   - Loaded by http, or by https without checking the certificate (tls)?
   - Signed, over the whole image and the version, and refused when the check fails? A CRC or hash in the same file is no signature.
   - Older signed versions refused?
   - Can another serial number in the request get another device's file or data (idor)?

What the user does, on a device they own
- UART: power off, find ground with a meter. Power on, measure the level (mostly 3.3 V, sometimes 1.8 V) and set the adapter to it.
  Connect ground, TX to RX, RX to TX, never the supply pin. Then picocom -b 115200 /dev/ttyUSB0
  Garbage = another speed: 57600, 38400, 9600. Record one whole start before typing.
  In the boot loader only help, version, printenv. Nothing that saves, erases or writes.
- Flash chip: flashrom -p ch341a_spi -r a.bin, a second time to b.bin, compare both.
- A changed or old image on the device: only with a copy of the flash and a way to restore it. It can kill the device.

Proof
- File and offset, the first and last 4 characters of a key, one request to your own device. A key that fits all devices is never tried
  on somebody else's.

Do not report
- Old versions without a reachable bug, pins on the board alone, the word "password" in a help text, public certificates.
- A root console on UART without a login is real but needs the device in hand: say so, usually low.

Fix
- Signed images with a version check in the boot chain, a key and password for each device, console off or with a login, certificates checked.

## Also: the login that looks for a word
- Small web servers skip the login when the address contains an allowed word (strstr, such as "currentsetting.htm" or ".gif"). Find the list in the program, then add the word as a
  parameter to a protected page.
