---
name: brute-force-rate-limit
description: "Brute force & rate-limit bypass. Use when attacking a login/OTP/token endpoint, or when 429/blocks stop you and you want to know what the limit counts."
metadata:
  user-invocable: "true"
---

# Brute Force & Rate Limit

On your own accounts, with few requests: the question is what the limit counts, not whether you can guess a stranger's password.

Test
1. Send 15 wrong values for your own account, then the right one. No block: no limit. Accepted although the others got 429? Then the
   limit only hides the answer, and guessing goes on. Compare length, text, redirect and Set-Cookie, not only the status.
2. What does it count? After a block change one thing; if the count starts again, that is the bypass:
   - the address it believes: X-Forwarded-For: 1.2.3.4, X-Real-IP, True-Client-IP, CF-Connecting-IP, another value each time
   - the path: /v1/, other case, a slash or ?x=1 at the end, the mobile API
   - the account as text: a space, upper case, user+1@
   - the session or the CSRF token: a new one for each try; a resend that gives new tries
   - many values in one request: a list ["0001","0002"], several GraphQL aliases, JSON for a form
   - many requests at the same moment: race-condition
3. Is the lock for one account, one address or everybody? With invented names, and stop at the first sign that it is everybody.
   A lock that a stranger can put on any account is a bug of its own, if the program wants it.
4. Other doors to the same secret: the login of the old API, password change, MFA, reset codes, coupon and invite codes.

A short list with your own right value in it (pairs, one address for each line; the three files have the same number of lines):
```bash
ffuf -mode pitchfork -w users.txt:USER -w pass.txt:PASS -w ips.txt:IP -rate 5 \
  -u https://t/login -X POST -d 'username=USER&password=PASS' \
  -H 'Content-Type: application/x-www-form-urlencoded' -H 'X-Forwarded-For: IP' -mc all -fr 'invalid'
```
Without -mode pitchfork ffuf tries every combination of the three lists.

Proof
- Numbers: tries allowed in a minute x lifetime of the code, against how many codes there are. And one right value of yours, found
  from the short list after the point where the limit should have stopped it.
- Never run all codes, never other people's accounts.

Do not report
- No limit on something harmless, or on a long random token. A 429 that you can avoid by waiting.
- A new real address for each try: everybody can do that, and it is no flaw of the app alone.
- No captcha. A code that dies long before it can be guessed.

## References
- https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Brute%20Force%20Rate%20Limit

## Also: a captcha that isn't checked
- Leave the field out, send it empty, as captcha[]=, a used one twice, one of another session, the vendor's test token (hCaptcha 10000000-aaaa-bbbb-cccc-000000000001), or the same call on
  the API. Proof: the action was done. Control: a broken token must fail.
- A counter that a good login resets: one login of your own between every few guesses.
- A new CSRF token for each try: ffuf -preflight login.req -preflight-var 'TOKEN:csrf=([[:alnum:]]+)'
