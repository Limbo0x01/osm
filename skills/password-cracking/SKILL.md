---
name: password-cracking
description: "Crack password hashes with hashcat or john, and guess logins without locking accounts. Use when you have a hash, a shadow file, an encrypted zip, a KeePass file or a handshake, or must plan a password spray."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Password hashes and guessing

Offline you guess against a hash: no limit, nobody notices. Online you guess against a login: accounts get locked and people can't work.
They need different care.

Offline
1. What is it? Look at where it comes from first, then: hashcat --identify hashes.txt
   32 hex characters can be MD5 or NTLM. Test your command on a hash whose password you know.
2. Is cracking needed? An NTLM hash works for some logins as it is (active-directory).
3. Mode (-m):
   0 MD5, 100 SHA1, 1400 SHA256, 1700 SHA512, 3200 bcrypt $2, 500 $1$, 7400 $5$, 1800 $6$, 1600 $apr1$, 400 phpass $P$,
   7900 Drupal 7, 10000 Django, 16500 JWT, 1000 NTLM, 5500 NetNTLMv1, 5600 NetNTLMv2, 2100 cached domain login,
   13100 Kerberos TGS RC4, 19600/19700 TGS AES, 18200 AS-REP RC4, 300 MySQL, 7401 MySQL 8, 12 and 28600 PostgreSQL,
   1731 MSSQL, 7300 IPMI, 22000 Wi-Fi, 13400 KeePass, 13600 or 17200 zip, 11600 7z, 13000 RAR5, 9600 Office 2013
   Only newer hashcat: 34000 Argon2, 35500 WordPress $wp$, 36100 yescrypt $y$. For $y$ also: john --format=crypt hashes.txt
4. A locked file: ssh2john, zip2john, keepass2john, office2john (john's run folder) print its hash with a name in front.
   Cut the name off for hashcat, or add --username.
5. Run, cheapest first:
   hashcat -m MODE hashes.txt words.txt
   hashcat -m MODE hashes.txt words.txt -r /usr/share/hashcat/rules/best64.rule     (best66.rule since version 7)
   hashcat -m MODE hashes.txt -a 6 words.txt '?d?d?d?d'     word and four digits
   hashcat -m MODE hashes.txt -a 3 '?u?l?l?l?l?l?d?d'
   hashcat -m MODE hashes.txt --show
   Your own list of company, product, city, season and year beats a huge one.
6. Slow kinds (bcrypt, Argon2, $6$, yescrypt): a small good list, then stop. Divide the number of guesses by the speed first.
osm's sandbox has no graphics card. Small jobs run there; if hashcat finds no device, use john. Big jobs: give the user the command.

Messages: "Exhausted" = not in this list. "Token length exception" = wrong mode or a name in front. "All hashes found" = use --show.

Online, only if the rules allow guessing
1. Find the lock rule: how many failures, in what time. Unknown: ask, or at most one guess per account and day.
2. Known: stay at least two below it, per account and time window. Other testers and the user's own typing errors count too.
3. One likely password for many accounts is a spray. It still locks when the count is wrong. Stop at the first lock.
4. Vendor defaults: the one documented pair, once.
5. Web logins and codes: brute-force-rate-limit. "No limit" must survive this test: after many wrong tries on your own account,
   does your right password still work? If not, they drop you silently.

Proof
- Number cracked of how many, in what time, with what list. Passwords only to the owner, by the agreed way, never in a report.
- Log in with one only if allowed, once. Delete hashes, lists and hashcat's potfile afterwards.

Do not report
- A strong hash as "passwords leaked in clear text". A missing lock where a limit or a second factor does the job.

Fix
- Argon2id, scrypt or bcrypt with a salt for each user; new passwords checked against leaked lists; a second factor; change what leaked.
