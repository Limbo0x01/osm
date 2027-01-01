---
name: saml-injection
description: "SAML SSO attack testing. Use when login uses SAML assertions (SAMLResponse POST to an ACS) — test signature stripping, XML signature wrapping, comment/XXE/XSLT tricks."
metadata:
  user-invocable: "true"
---

# SAML Injection

## Shortcut
Decode the SAMLResponse (POST: base64 only; in an address: raw deflate as well). Send it again unchanged first: if that fails, your encoding or the time is wrong. Then, without forging: the same answer twice (replay), and one made for another app (Audience, Recipient). Then change `<NameID>` to your second account: (1) try removing the `<Signature>` entirely (signature stripping); (2) if that fails, XML Signature Wrapping (XSW) — keep the signed node but add a forged unsigned one; (3) try the comment-truncation bug and XXE/XSLT in the assertion. SAMLRaider automates decode/edit/XSW.

## Detection
- Intercept the `SAMLResponse` POST to the ACS URL; base64/inflate-decode it to XML.
- Strip the signature or change `NameID` and resend: if you're logged in as the new identity, it's exploitable.
- False positives: a 500/redirect-to-login is rejection, not bypass. Confirm an authenticated session as the forged identity.

## Payloads
Signature stripping (remove `<ds:Signature>`, set NameID):
```xml
<saml2:NameID>admin</saml2:NameID>   <!-- no Signature element at all -->
```
XSW (clone + forge; verifier checks signed node, app reads forged):
```xml
<SAMLResponse>
  <Assertion ID="forged"><Subject><NameID>admin</NameID></Subject></Assertion>  <!-- unsigned -->
  <Assertion ID="orig"><Subject><NameID>you</NameID></Subject><Signature>...URI=#orig...</Signature></Assertion>
</SAMLResponse>
```
Comment truncation (CVE-2017-11427 family): `<NameID>admin<!--x-->@evil.com</NameID>` -> parsed as `admin`. For emails: hold `bob@acme.test.yours.test` at the IdP and send `bob@acme.test<!---->.yours.test`; the signature stays valid, as comments are not signed.
XXE / entity smuggle (signature covers content, not entity expansion):
```xml
<!DOCTYPE x [<!ENTITY f SYSTEM "file:///etc/passwd">]> ... <AttributeValue>&f;</AttributeValue>
```
XSLT in `<ds:Transform>` -> file read/SSRF.

## Bypasses
- Try all 8 XSW positions (SAMLRaider presets) — implementations differ on which node they verify vs consume.
- Self-signed/accepts-any-cert -> re-sign your forged assertion with your own key.
- Only the Response or only the Assertion signed? Change the part that isn't.
- Several companies on one app: does an IdP of your test company log in an email of another company's domain?
- Old libraries with published bypasses (`knowledge` has more): ruby-saml CVE-2024-45409 (fixed 1.12.3, 1.17.0), CVE-2025-25291 and 25292 (1.12.4, 1.18.0), CVE-2025-66567 and 66568 (1.18.0); samlify CVE-2025-47949 (2.10.0).

## Escalation & Impact
- Authenticate as any user (admin) -> full account takeover / SSO bypass across the SP. XXE/XSLT -> file read/SSRF/RCE on the SP.
- Proof: logged in as your second test account with an answer that you changed, and the same with a broken signature refused.
- Do not report: a readable assertion, a missing signature on one part when the other covers it, a replay within seconds alone.

## Tools
- [SAMLRaider](https://github.com/SAMLRaider/SAMLRaider) (Burp), [XSW Burp ext](https://github.com/d0ge/XSW), ZAP SAML add-on.

## References
- https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/SAML%20Injection
- https://epi052.gitlab.io/notes-to-self/blog/2019-03-07-how-to-test-saml-a-methodology/

## Also: an answer nobody asked for
- Post your own valid answer again, without InResponseTo. Taken is often a feature; the finding is a forced login of another person, a replay, or an account joined by mail from a company that you control. Change only the
  company's name in the address and keep the assertion.
