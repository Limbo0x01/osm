---
name: mfa-bypass
description: "MFA / 2FA bypass testing. Use when a login asks for a second factor: an OTP by app, SMS or mail, backup codes, a remembered device."
metadata:
  user-invocable: "true"
  credit: "written for osm, with ideas from Claude-BugHunter by Sachin Sharma (CC BY 4.0), see LICENSES"
---

# MFA bypass

Setup
- An account of yours with MFA on, and a second one. Walk the login once and keep every request: after the password,
  after the code, and the cookie or token of each step.

Test, the cheap ones first
1. Skip the step: with the cookie from after the password only, ask for a page and for an API call that need a login
   (/api/me). Also by other ways in: the mobile or old API, OAuth, password reset, "magic link".
2. The code: empty, missing, null, [], true, 000000; the code of your second account; one that was used already; an old
   one after a new one was sent.
3. Whose login is it? Change the user id, email or phone in the verify or send request to the other account's.
4. Is the code in an answer, a header, the page or a push message's data?
5. Limits: send 15 wrong codes, then the right one. Still accepted: no lockout. Does a new login, a resend, another
   IP header or a new session reset the count? Work out if it can be guessed: 1,000,000 codes against its lifetime. Don't
   send them all to a real target.
6. Does a wrong start of the code answer differently from a right one (text, length, time)? Then it falls digit by
   digit. Stay in one session: a new login makes a new code.
7. One code from many requests at once: playbook race-condition.
8. Turning it off or changing the phone: without the password or a code? By CSRF? Are the sessions from before it was
   turned on still valid? Which actions ask for the code again (new password, API key, payout), and is it the server that
   asks or only the page?
9. "Remember this device": does the cookie work for another account? Is it guessable, or valid after a password change?
10. Backup codes: reusable, short, readable again through the API?

Proof
- A protected answer with the account's own data, for a session that never gave a valid code. Beside it the same request
  for a session that stands where the normal flow asks for the code.

Do not report
- Changing {"success":false} to true in your own browser, when the server still refuses the next request.
- A 200 on the page's shell without the account's data.
- No lockout, with a code that dies long before it could be guessed: low at most, and say the numbers.
- It needs the victim's password: say so, and don't call it a full takeover.

## Also: push, second logins, what the token says
- Push: is a number to compare shown? Is there a limit? Can the request switch it off? Does "approve" take the id of another session? Only your own phone.
- Logins beside the nice one, your own account: Jira /rest/auth/1/session, Exchange /EWS/Exchange.asmx and ActiveSync, Drupal /user/login?_format=json, SharePoint /_vti_bin/Authentication.asmx. A session without
  the second factor?
- Single sign-on: read amr and acr in the token after a password only, and lower acr_values in the request. Does the app let you in?
- Passkeys: passkeys.
