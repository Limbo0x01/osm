---
name: webhooks
description: "Webhook receiver testing: forged and repeated events. Use when a target takes events from Stripe, GitHub, Slack or Shopify (/webhook, /hooks, Stripe-Signature, X-Hub-Signature-256) and acts on them."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Webhooks: who really sent this event?

The target has an address where a payment or code service reports events. Anybody can post there. Only the signature says who it was.
The other direction, where you give the target an address to call, is playbook ssrf.

Find it
- /webhook, /webhooks/stripe, /api/stripe, /hooks, /callback, /ipn, /integrations/NAME; scripts, help pages and public code name the path.
- POST {} and read the error: "No signatures found matching the expected signature" is Stripe's library.

How they sign (HMAC-SHA256 over the raw body)
- Stripe: Stripe-Signature: t=SECONDS,v1=HEX over "SECONDS.BODY"; its library refuses after 300 seconds.
- GitHub: X-Hub-Signature-256: sha256=HEX over the body. No time in it.
- Slack: X-Slack-Signature: v0=HEX over "v0:SECONDS:BODY", with X-Slack-Request-Timestamp, 5 minutes.
- Shopify: X-Shopify-Hmac-Sha256: BASE64 over the body.
- Standard Webhooks: webhook-id, webhook-timestamp, webhook-signature: v1,BASE64 over "ID.SECONDS.BODY"; the key is the base64 after whsec_.

Test, always with an event about your own test order or account
1. The event without a signature header. 2. With an empty one. 3. With a wrong one.
4. Signed with an empty key, in case the setting was never filled in:
   printf '%s' "$BODY" | openssl dgst -sha256 -hmac ''      (take the hex after the = sign)
5. A real delivery with one value changed and the old signature. You get a real one from your own integration, or from "resend" at the provider.
6. The same real delivery twice, and again after ten minutes: does your account get the goods or the credit twice?
7. An event from YOUR OWN account at the provider, or a test-mode event: does the target check whose account it came from?
8. Meaning: an older event after a newer one (cancelled, then paid). Does it compare amount and currency with the order, or only read "succeeded"?
9. If the target sends webhooks itself: does it sign them, can a normal member change the address or read the secret, and do the delivery logs
   show the answer of the called address (that turns a blind ssrf into a readable one)?

What an answer means
- 200 proves nothing: many receivers say 200 to everything and throw it away, or check later in a queue. Look at the state: is your order paid?
- 400 or 401 for 1 to 5: the check works. Stop there.

Least harm: only your own order, the smallest amount, no event that refunds, deletes or mails others. Tell the program which order is false.

Proof
- The request you sent, and your own order or plan before and after it. For a repeat: the balance after the first and after the second.

Do not report
- A path that is known, an answer 200 without an effect, a comparison that isn't constant-time (you can't show it over the net), a missing time
  check where the second event changes nothing.

Fix
- Check over the raw bytes before parsing, refuse if the key is empty, a time window, save each event id once, and ask the provider for the
  object by its id before giving anything out.
