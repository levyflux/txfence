# Design notes

## Why this exists

Every custody provider now ships a policy engine (Coinbase CDP, Privy, Turnkey, OKX Agentic Wallet, MetaMask), and each one only works with its own custody. On-chain options (Safe Zodiac Roles, ERC-7579 session modules, MetaMask delegations) each have their own policy format and only work with their own account type. The closest open-source project, Open Wallet Standard, gates by chain and expiry but not by what a transaction does (its issue #153).

txfence is the missing middle: one portable, self-hosted policy that checks the content and effects of what is being signed, in front of whichever signer you already use.

## Threat model

In scope:
- The agent is manipulated (prompt injection, encoded prompts, poisoned tool output, a compromised dashboard feeding it instructions) and asks the wallet to do something harmful.
- A tool describes one thing and encodes another (recipient swap, hidden approval).
- Several agent processes race to spend the same budget.
- Someone edits the local log after the fact to hide a decision.

Out of scope (for the off-chain engine):
- An attacker with code execution in the process holding the inner key. Run the inner signer in a separate process, KMS or HSM; on-chain enforcement is the defense for a compromised host.
- Malicious RPC nodes lying in simulation. Simulation adds evidence; the static policy still applies.
- Contracts that do something else on the chain than in a simulation. They can notice that they run in one, or change in between. The same applies.

## Decisions

- **Default deny, fail closed.** Unknown is refused. Errors in simulation, approval, the store or the audit log refuse.
- **Decide on bytes, not claims.** The agent's description of a call is never an input.
- **Pure evaluation.** `evaluateIntent` and `evaluateEffects` have no I/O or clock, so policies are unit-testable and the same logic can later be compiled to on-chain checks.
- **Budgets are reserved at signing time**, before broadcast. A signed transaction that is never mined still counts (conservative). Call `store.release(id)` only if you know it will never land.
- **Base units, no oracle.** USD limits need a price feed, which is another trust and failure point. Out of scope for now.
- **Human overrides are logged.** When an approver allows going over a window, the charge is recorded without enforcing that window, and the approval is in the audit entry.
- **Raw `sign` and EIP-7702 authorizations are not exposed** by the guarded account at all.

## Next

1. Done: MCP server (`txfence` bin) with approvals through MCP elicitation. Approval prompts go to the client UI, which the model cannot answer for the person; clients without elicitation are refused.
2. Policy compiler: Zodiac Roles, ERC-7579 hooks and session policies, ERC-7715 permission requests. The off-chain engine stays as the fast, explainable first line.
3. Done: simulated approval events (ERC-20, ERC-721, ERC-1155, Permit2), and ERC-1155 transfers.
4. Solana, Redis/Postgres stores, OWS and custodial backends.
