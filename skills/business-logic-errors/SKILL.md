---
name: business-logic-errors
description: "Business logic flaw testing. Use when testing checkout, discounts, refunds, reviews, quantities, or any multi-step workflow where you can bend the intended rules."
metadata:
  user-invocable: "true"
---

# Business Logic Errors

## Shortcut
Walk each workflow and ask "what did the dev assume I can't do?" Try: negative/huge/zero quantities and prices, reusing one-time codes (and racing them), refund-but-keep-access, currency arbitrage, skipping/reordering steps, and tampering server-side values the UI doesn't expose. Scanners miss these — test by hand against the business rules.

## Detection
- Write the rule down first, from their help page, terms or price list. Without a broken rule there is no bug.
- Capture a legit workflow, then replay with manipulated values/steps and check if the final state (balance, access, order total) is wrong in your favor.

## Payloads
Price / quantity manipulation:
```
quantity=-1            # negative to credit balance
quantity=0             # free item
price=0.01 / price=-5  # tamper server-bound price field
delivery_fee=-10       # negative fee reduces total
coupon=SAVE50&coupon=SAVE50   # stack a single-use code (HPP / mass assignment)
```
Workflow abuse:
- Apply discount to non-discounted items by editing the server request.
- Pay in USD, request refund in EUR (conversion arbitrage).
- Change the cart after the payment was started; take out the item that made the coupon valid; send the same idempotency key with another amount.
- Buy premium -> cancel/refund -> check feature still active.
- Flip access flags with Burp Match & Replace: `"isPremium":false` -> `true`, `"role":"user"` -> `"admin"`.

## Bypasses
- Single-use coupon / vote / comment enforced non-atomically -> race it (fire N parallel requests; see race-condition skill).
- Step N trusts a value set in step 1 -> change it at step 1, or jump straight to step N skipping validation.
- Rounding: transfer sub-precision amounts (0.5 satoshi) that round down for sender but up for receiver to mint value (HackerOne #176461).

## Escalation & Impact
- Direct financial loss (free/underpriced goods, infinite refunds, minted balance) = high impact.
- Privilege/feature access without payment -> unauthorized access.

## Proof
- The rule, the steps, and the state the SERVER holds: order total, invoice, balance, access. Stop before money moves: show the total, then cancel. If it can't be shown without paying: the smallest amount, once, and tell them.

## Do not report
- A changed price or `isPremium:true` only in your browser, when the server calculates again.
- Something their rules allow (two accounts, stacking offers), or a loss only for yourself.

## Tools
- Burp Repeater + Match & Replace (flip boolean/role flags), Turbo Intruder (race single-use actions).

## References
- https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Business%20Logic%20Errors
- https://portswigger.net/web-security/logic-flaws

## Also: payment result from the browser, company sign-up
- After a payment window the page itself may tell the shop "paid". On your own cheapest unpaid order send a made-up success. Does the shop ask the payment firm?
- Company accounts, both yours: an address at the other's domain, a subdomain, a +tag: do you join by yourself? An invite taken by another address, twice, after withdrawal? A domain claimed
  before its owner does: are you admin of those who come later?
