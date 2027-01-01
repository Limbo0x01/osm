---
name: password-reset
description: "Password reset and account recovery testing. Use when a target has forgot-password, reset links, or OTP recovery."
metadata:
  user-invocable: "true"
---

# Password Reset Testing

Two accounts of yours, alice and bob, each with a mailbox you read. Never ask for a reset of anybody else.

Test
1. Ask for a reset and read everything: is the token or code in the answer, a header, a cookie? Is the link plain http?
2. Where does it go? Email twice, as a list (email[]=bob&email[]=alice), with a comma, a space or a line break; one in the address and one in
   the body. Did alice's mailbox get bob's link?
3. Whose host is in the link? Host, X-Forwarded-Host (host-header), on your own reset. The link was opened at once? That may be a mail
   scanner, not the victim.
4. The last step: alice's valid token with bob's id or email. Token empty, missing, null, 0, []. An expires= or a user in the link changed.
5. The token: ask five times for alice and compare. Time, counter, user id, a hash of the email (insecure-randomness)? A code of
   4 to 6 digits: how many tries (brute-force-rate-limit), and is it bound to the account it was sent to?
6. Its life: used twice? After a day? Does the second mail kill the first link? Two uses at the same moment: race-condition.
7. After the reset: are the old sessions and other links dead, does a pending email change die, is MFA still asked?
8. Around it: change password without the old one, or by CSRF; a redirect parameter (open-redirect); the new password in an answer or a log.
9. Does the answer or its time say whether an address exists?

Leaks of the address with the token: scripts of other companies on the reset page can read it; look at what they send in the browser's
network list. The Referer carries it to other sites only if the page sets Referrer-Policy: unsafe-url or no-referrer-when-downgrade.

Proof
- Bob's password set by alice without bob's mailbox, then logged in as bob; or bob's link in alice's mailbox; or the mail with your host
  in the link. With the normal request refused beside it.
- For lifetime and sessions: before, the event, after, with the times.

Do not report
- Reset mails without a limit, or a name that can be told from the answer, where the program doesn't want them.
- A token in the address, a long lifetime or a link that stays valid until used, if nothing follows from it.
- "Mail sent" for a changed request, without the mail.
