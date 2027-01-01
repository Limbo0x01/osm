---
name: tls
description: "TLS and certificate checks: weak versions, ciphers, expired or wrong certificates, apps that accept any certificate. Use when asked about SSL, https settings, testssl or verify=False, or before reporting a TLS result."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# TLS and certificates

Two jobs. Server settings: quick to test, mostly worth little. Programs that accept a wrong certificate: real bugs, because anybody on the
way can read and change everything.

Server
1. Certificate: openssl s_client -connect HOST:443 -servername HOST -verify_hostname HOST </dev/null 2>/dev/null | grep -E 'Verify|subject|issuer'
   Good = "Verify return code: 0 (ok)". Without -servername you get another site's certificate and a false alarm.
   Dates: openssl s_client -connect HOST:443 -servername HOST </dev/null 2>/dev/null | openssl x509 -noout -dates -ext subjectAltName
2. Versions and ciphers: nmap -sT -Pn -p443 --script ssl-enum-ciphers HOST, or testssl.sh -p -s -U HOST:443
3. One old version by hand: openssl s_client -connect HOST:443 -servername HOST -tls1 -cipher 'DEFAULT@SECLEVEL=0' </dev/null
   "New, TLSv1.0, Cipher is ..." = the server agreed. "no protocols available" = your own openssl refused; it says nothing about the server.
4. Old big holes: nmap -sT -Pn -p443 --script ssl-heartbleed,ssl-ccs-injection,sslv2-drown HOST. Once. Keep no leaked memory.
5. Mail and others: openssl s_client -starttls smtp -connect HOST:25 (also imap, pop3, ftp, ldap, postgres, mysql).
6. HSTS: curl -sI https://HOST/ | grep -i strict-transport
Behind a CDN you test the CDN, not the company's server.

What it is worth
- High: Heartbleed, SSLv2 with the same key, a private key that is public, ROBOT shown by testssl.
- Medium: SSLv3, export, NULL or anonymous ciphers, if a handshake really ended with them.
- Low, or only for a standard such as PCI DSS: TLS 1.0 and 1.1, 3DES, CBC, no forward secrecy.
- Advice, no finding: no TLS 1.3, no OCSP stapling, no CAA, no preload, a wildcard, no post-quantum key exchange.
- Public certificates may live 200 days if issued since 15 March 2026, 100 days from 15 March 2027. Short is right.

Programs that connect out (apps, agents, updaters, webhooks)
1. In code: verify=False, CERT_NONE, InsecureSkipVerify: true, NODE_TLS_REJECT_UNAUTHORIZED=0, rejectUnauthorized: false, curl -k, an empty
   checkServerTrusted, a hostname check that always says true.
   Does it run in production, or only in tests and against localhost? Can the user switch it on by mistake?
2. By test, against a server of your own, three certificates: a) self-signed, b) valid but for another name, c) expired.
   Each must be refused before any data is sent. b) is the one often forgotten.
   Your proxy's CA installed on the device makes a) pass: remove it first. No pinning is not a bug.
3. From outside: give a webhook or import the address of your server with a bad certificate. A request that arrives shows it.
   Your server must be in the scope of osm's sandbox, or the user runs it.
4. After a failed handshake: does it fall back to http?

Proof
- Server: two different tools, or the full handshake output. Program: the request on your server, and the same test with a good certificate.
- Say what flows there: passwords, tokens, updates. That decides the severity.

Do not report
- BEAST, Lucky13, BREACH as "potentially vulnerable", a grade from a test page, settings of a host without private data.

Fix
- TLS 1.2 and 1.3 with ECDHE and AEAD ciphers, automatic renewal and an alarm. In code: remove the switch and add the private CA to the trust store.

## Also: client certificates between services
- With test certificates: none at all (asked for is not demanded); self-signed, expired, broken chain; a valid one of the same CA that names ANOTHER service. The last one passes where only the chain is checked.
