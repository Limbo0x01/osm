---
name: smart-contracts
description: "Smart contract auditing (Solidity, EVM, DeFi). Use when the scope has contracts or an Immunefi program: access control, accounting, oracles, reentrancy, signatures, upgrades."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Smart contracts

Only on a local copy: anvil or a fork of the chain on your machine. Never send a transaction to the real contract, not even a harmless one.

First
1. Is the code at the address in scope the code in the repository? Verified source, compiler version, proxy and its implementation.
2. Read the documents and old audits: what must always hold? Write three to five such sentences ("shares never pay out more than was put in",
   "only the owner of a position closes it"). Each bug breaks one.
3. For every external function: who may call it, what does it change, whose money moves?

Look for
- Access: a function without its modifier, initialize() still open on the proxy or the implementation, tx.origin, roles that can be given away.
- Accounting: two functions that should change the same number and only one does; rounding in the caller's favor; division before multiplication;
  an early return that skips one of the updates; pairs that don't undo each other (deposit and withdraw, open and close);
  a token that takes a fee or changes balances by itself; tokens sent in directly (the first depositor of a vault, ERC-4626).
- Order: an outside call before the state is written, also through ERC-721, ERC-777 and ERC-1155 hooks, in another function, or in a view that others read.
- Price: a pool's price of this moment, moved by a flash loan; an oracle's old, zero or wrongly scaled answer; on an L2, no check that the sequencer was up.
- Signatures: no nonce, no chain id, no contract address, no end date; ecrecover that gives 0.
- Return values of tokens that don't revert; loops over lists that others can lengthen; a transfer that fails and blocks everybody.
- Upgrades: storage in another order, a missing _authorizeUpgrade, selfdestruct or delegatecall to a given address.
- The unhappy ways: pause, liquidation, zero, the last user who leaves, the same address twice, exactly at a limit (> or >=).

Tools: slither . (its hits are leads), forge test -vvv, forge fuzz and invariant tests made from your sentences.

Proof
- A Foundry test against a fork at a fixed block (vm.createSelectFork) that starts with an ordinary address and ends with its balance before and
  after. Count what the attack costs: fees, flash loan, how much liquidity there is.
- No vm.prank as the owner and no vm.store in the attack itself: with those it proves nothing.

Do not report
- What only the trusted owner can do, when the documents say so. Gas, style, a missing event. A theory without a test.

## Also: Solana, Cosmos, votes, callbacks, bridges
- Callbacks (onFlashLoan, executeOperation): msg.sender must be the pool and initiator this contract. Votes counted from balanceOf now: a loan votes. tx.origin == msg.sender proves nothing since EIP-7702.
- Swap with minimum 0 or no deadline: show it on a fork with your balance before and after.
- Bridge: who sets the trusted signers or root? Is a zero root trusted after an upgrade? Is the chain id inside the signed text, the nonce marked before the call?
- Solana: a program account the caller picks; create_program_address with the caller's bump; an account read without an owner check; authority without is_signer; UncheckedAccount. Off-chain readers must drop failed
  transactions (meta.err).
- Cosmos: in BeginBlock, EndBlock and message code every panic or random order (maps) stops the chain.
