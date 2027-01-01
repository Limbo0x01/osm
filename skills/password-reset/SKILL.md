---
name: password-reset
description: "Password reset and account recovery testing. Use when a target has forgot-password, reset links, or OTP recovery."
metadata:
  user-invocable: "true"
---

# Password Reset Testing

Test only with your own test accounts. Prove each flaw on an account you own; never take over anyone else's.

## Token quality
- Weak or predictable tokens: short, sequential, timestamp- or user-id-derived, low entropy. Request several resets for your own account and compare.
- Token not expiring, or reusable after a successful reset. Use the same link twice on your own account.
- Token bound to the wrong account, or accepted with a different email/user parameter.

## Leakage
- Token in the URL leaks via Referer to third-party resources, browser history, and server/proxy logs.
- Token returned in the API response to the reset request itself.
- Reset link sent over plain HTTP, or token visible in page source/analytics.

## Host-header poisoning
- Reset email link built from the Host or X-Forwarded-Host header: request a reset for your own account with a poisoned host and see where the link points. Only your own mailbox.

## Parameter tampering
- Email parameter changed, duplicated, or sent as an array (email[]=victim&email[]=you) so the token goes to the wrong inbox.
- Parameter pollution, JSON vs form body confusion, unicode/whitespace in the email.
- Missing old-password check on the change-password form while logged in.
- CSRF on change-password and on the reset submission.

## Enumeration and limits
- Different responses or timing for existing vs non-existing emails.
- No rate limit on reset requests (email bombing) or on token/OTP guesses.
- OTP: short codes, no attempt limit, no expiry, code reusable, code not bound to the session/account.

## Session and flow
- Sessions not invalidated after reset: old cookies keep working.
- Reset does not require the token at all, or a blank/null/zero token is accepted.
- Race conditions: parallel token use, or requesting many tokens so several stay valid.
- Open redirect after reset, or redirect parameter honored on the reset page.
- Password policy not enforced on reset, or the new password echoed/logged.

## Safe proof
- Two accounts you own: request, tamper, and complete resets only between them.
- Show the flaw (link points to your host, token reused, session survives) and stop; report impact without touching real users.
