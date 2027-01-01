---
name: token-contracts
description: "Token and meme coin checks (ERC-20, Solana SPL, Token-2022). Use when asked whether a token is a honeypot or a rug pull, or what its owner can still do to holders."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# What can this token's owner do to you?

Reading only. Say what the code allows, not whether to buy.

EVM
1. Verified source? Without it, say so first: most of the rest is then a guess. A proxy: who may change the code?
2. Can everybody sell? In transfer and _update: lists of blocked addresses, a switch for trading, a highest amount, a wait, a fee that can be set
   without a limit. Check it on a local fork: buy, then sell as an ordinary address, also after the owner's functions were called.
3. New supply: who may mint, also under another name, or write balances directly in assembly?
4. The owner: owner() and roles. "Renounced" means little when a second role or a hidden address stays.
5. Liquidity: who holds the pool's tokens, locked where, until when? A lock contract that the owner controls is none.
6. Holders: the share of the largest ten, without pools and burn addresses; were they all paid from one address?

Solana
- spl-token display MINT: mint authority (new supply) and freeze authority (your account can be stopped) should be empty.
- Token-2022 extensions: permanent delegate (takes tokens from anyone), transfer hook (foreign code at each transfer), transfer fee and who may raise
  it, default account state frozen, non-transferable, close authority.
- Metadata that can still be changed; the pool's tokens burned or held by whom.

Answer
- A table: power, who holds it, where in the code, can it still be used. Then what you couldn't check.
- A contract that is safe today and can be upgraded tomorrow is not safe.

For a bug in a token's code that a stranger can use: smart-contracts.
