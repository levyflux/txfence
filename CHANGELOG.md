# Changelog

## Unreleased

**Simulation did not see approvals, ERC-1155 tokens, or an NFT swapped for another of the same collection.** The simulation read only `Transfer` events. So a transaction could give an approval that no rule checked: for example a direct call to `approve(token, spender, amount, expiration)` of Permit2 (`0x87517c45`), a permit that a contract uses for you, or an approval function that a token names in its own way. With `onViolation.unknownContract` set to `ask`, a person approving such a call saw nothing of it. ERC-1155 tokens that left the wallet were not seen at all. And NFTs were counted per collection, so a call that took NFT 7 and gave back NFT 8 of the same collection looked like no change.

- The simulation now also reads `Approval` and `ApprovalForAll`, the `Approval`, `Permit` and `Lockdown` events of Permit2, and `TransferSingle` and `TransferBatch` of ERC-1155. NFTs and ERC-1155 tokens are counted per token id.
- What the transaction lets others take at its end is checked like the same approval in calldata. The token must be in `assets` (an NFT contract may instead be in `contracts` with the function), the spender or operator in `recipients` or `contracts` (otherwise `onViolation.unknownContract`), and an allowance must keep to `approvals.allowUnlimited`, `perTx` and `askAbove`. One NFT counts as one. An approval that the calldata gives itself is not checked twice, unless the simulation shows a larger allowance, as when `increaseAllowance` adds to one already there. The findings say that the simulation shows it: `simulation shows that …`, or `Simulated approval of …` for an amount over a limit. A transaction that gives an approval to a spender who is not in the policy is now asked about or refused.
- Many tokens report an `Approval` also when `transferFrom` uses an allowance up, with what is left. So that this does not count as an approval given, `viemSimulator` simulates the transaction once more, between reads of each allowance (`allowance(owner, spender)`), and keeps only the allowances that grew, at what they are after it. This is one more `eth_simulateV1` request, only when the transaction reports an ERC-20 `Approval` of the account. It runs on the block that the first simulation ran on, so a block that lands between them changes nothing. An allowance that it cannot read counts as given, as reported. So do all of them if this second simulation fails, if the transaction does not report the same there, or if the node does not say which block it ran on, or runs it on another one.
- NFTs and ERC-1155 tokens of one contract that leave the wallet are added up before `perTx` and `askAbove` apply. One that comes in does not make up for one that leaves. The finding names them: `simulation shows 2 of <token> (id 7, 9) leaving the account`.
- With a simulator, `approve(x, 0)` on an NFT contract that is in `assets` no longer passes for any `x`, the known limit of 0.1.3: the simulation shows that it approves NFT 0, and `x` is checked.
- A log of any of these events that is not in hex makes the simulation fail, as for `Transfer`, so a node cannot write text into the form.
- An ERC-1155 transfer of tokens out of the wallet whose ids and amounts cannot be read, such as a batch with fewer ids than amounts from a token that does not compare them, is decided by `simulation.onUnavailable` (deny by default), with the finding `simulation-unreadable`. The rest of the transaction is still checked. Failing the whole simulation instead would let any contract hide what else leaves the wallet behind such a log.
- MCP server: the approval form shows NFTs and ERC-1155 tokens with their id, for example `• apes #7` or `• 5 of token <token> #3`, and `• an amount of token <token> that the simulation cannot read` for such a transfer. Then, under `In a simulation, this lets others take from the wallet later:`, a line per approval, for example `• <spender> may spend up to 5 usd of token <token>`. It then says that the simulation reads only standard token events (ERC-20, ERC-721, ERC-1155, Permit2), and does not show other rights that the transaction may give, such as owning a contract. `check_transaction` gives the approvals in `simulation.approvals`.
- Library: `SimulationResult` has new optional fields `approvals` and `unreadable` (the token contracts of such transfers), and `AssetChange` a new optional field `id`. A simulator of your own works as before, and what it reports is checked as before. Approvals are checked only if it reports them, so add them, for example with the new `approvalsFromLogs`. `changesFromLogs` now gives a change per NFT or ERC-1155 token id, not one per collection. Also new: `evaluateApprovals`, `describeApproval`, `unreadableFromLogs` and the type `SimulatedApproval`. The audit log has the `id` of such changes, the approvals in `simulation.approvals`, and `simulation.unreadable`.
- To find out whether this happened to you, look up the transactions of the `contract-call` entries in the audit log (the hash is in `result`), first those a person approved, and see whether they gave approvals. Take back those you do not want.

## 0.1.3 (2026-12-22)

Security release. Everyone on 0.1.2 or older should update.

**Calldata with an odd number of digits was checked as one call and signed as another.** viem signs `0x95ea7b3…` as if it were `0x095ea7b3…`. So an unlimited `approve`, written without its first `0`, was checked as a call to an unknown function. The default policy refused it. With `onViolation.unknownContract` set to `ask`, a person was asked to approve that call, and if they did, the unlimited approval was signed, past `approvals.allowUnlimited` and the check of the spender. When you use the library, calldata without `0x` in front did the same, because viem skips the first two characters, whatever they are. Calldata that is not `0x` and whole bytes of hex is now refused (`invalid-calldata`), and the MCP server does not take it as `data`.

- Through the MCP server, the node fills in the transaction before it is signed. anvil turns such data down there, so nothing was signed. A node that reads it the way viem does would have let it through.
- To find out whether it happened to you, look up the transactions of the `contract-call` entries in the audit log (the hash is in `result`), first those a person approved. If the data of one does not start with the `selector` of its entry, it was signed from such calldata.

**MCP server: a payment that was never made could be reported as confirmed.** This happened when another transaction used the nonce of the payment, for example because the owner cancelled it in another wallet. `send_transaction` still answered `Confirmed`, with the hash of the payment that was not made. When it finds the other transaction, it now answers `Not executed`, with `status: "replaced"` and the other hash in `replacedBy`. If the owner only raised the fee, the answer is still `Confirmed`, now with the hash that is on chain and the old one in `replaces`. But if the block of that transaction seems to be older than the request, it can also be an earlier payment of the owner, so the answer is `unknown`. Two equal requests, for example sent at the same time, can also end up as one and the same transaction. Only one of them is now confirmed, and the other gets `Not executed`. If the client cancelled one of the calls, the other one is confirmed.

**MCP server: a payment that was already sent could look like a failed one.** `send_transaction` waited up to 120 s for the result, but clients built on the official TypeScript SDK give up after 60 s by default. If the node stopped answering or the payment was slow to be mined, the agent saw only a timeout, without the hash. If the connection to the node broke during or after sending, the agent got a plain error. Either way it could pay again.

- Once a payment is signed, the answer is an error only if the node clearly turned the payment down: for example because of insufficient funds, a fee that is too low, or a nonce that another transaction used. If the result is not known, the answer has the hash, `status: "unknown"` and a warning not to send the payment again.
- Once a payment is signed, `send_transaction` now answers at the latest 55 s after it was called, time for approval included, with or without a result. If it is signed later than 50 s after the call, the node gets up to 5 s from then on, but if it is signed within 60 s, the answer also comes within 60 s.
- If the client cancels the call before the payment is signed, for example while a person is still deciding, the payment is no longer sent, and it does not use up the budget. The official TypeScript SDK cancels when it times out.
- Known limit: a client that gives up before the answer comes still does not see the hash. It is in the audit log.

**MCP server: new tool `transaction_status`.** After an `unknown` result, the agent could not find out what became of the payment. Now it can look it up by its hash. The answer is `success`, `reverted`, `replaced`, `pending` or `unknown`. Only `reverted` and `replaced` mean that the payment was not made and never will be, and the tool says so only if it has found the transaction that failed or took its place. If the owner only raised the fee in another wallet, the payment was made: the answer is `success`, with the old hash in `replaces`. If a payment was not made, but an equal one in the log was, or still can be, the answer names that one in `equalPayments`, so that the agent does not pay twice.

- It knows the transactions in the audit log that this wallet signed, also from before a restart with the same `--state`. If you use `createMcpServer` with your own `AuditSink`, add the new optional method `read()`, which gives back every record whose `append` is done, with all its fields. Without it, and with `MemoryAuditLog`, the tool knows payments only until a restart. It then says so in `warning`, and never says that a payment can be sent again.
- The audit log now has two more fields for each signed transaction: `nonce`, and `callHash`, a hash of the recipient, value and calldata. If your `AuditSink` has a column for each field, add these. Existing logs stay valid. Payments that an older version signed have no nonce there, so their answer can stay `unknown`. Look the wallet up in a block explorer before you send one of them again.

**MCP server: errors gave the agent the RPC URL, and sometimes a signed transaction.** When a tool failed, the agent got the full error text of viem, with the RPC URL and the request. The URL often has an API key in it. When the node turned a payment down, for example because of a rate limit, the request was the signed transaction, and whoever has that can still send it until its nonce is used. The agent now gets a short reason in the words of the node, for example `insufficient funds for gas * price + value`. In it, `[hidden]` stands for URLs, parts of the RPC URL, what a server was asked, and hex data longer than a hash. The audit log gets the same short reason. Before, it could have the URL and the request of a remote signer or an approval function that failed.

- If an agent may have seen such an error, replace the API key of your RPC URL. What is already in an audit log stays there.
- If the node or the signer stops a payment before it is signed, the answer of `send_transaction` now starts with `Nothing was sent`.
- The reason why a simulated transaction reverts is short and on one line too. Before, a contract could add lines of its own to the approval prompt.
- When you use the library, you still get the errors of viem as they are. Do not pass their `message` to a model. The new option `secretUrls` of `createFence` hides the URL of your node in findings and in the audit log.

**MCP server: the approval form did not show native coin that went along with a token call.** A transaction that pays 500 usd in a token can also send 0.05 ETH to the token contract. The form only said `Send 500 usd of token …`. By default, a policy refuses native coin on a token call, unless the token contract is in `recipients`, or in `contracts` with `allowValue`. If the native coin broke a rule, the form gave the rule as a reason, though not always with the amount. If it broke none, the form did not mention it at all. The form now always shows it, and that the token contract gets it: `Send 500 usd of token <token> to <payee>, and send 0.05 eth to <token>`. The same goes for token approvals and `setApprovalForAll`, and for the answer of `check_transaction`.

- To find out if this happened to you, look in the audit log for requests that a person approved (`"approved": true`), with an intent of kind `token-transfer`, `token-approval` or `operator-approval` and a `value` other than `"0"`.
- If a person declines a request, the reason is now `human declined`. Before, it was misspelled `human declineed`.

**MCP server: the approval form did not show what the simulation saw leaving the wallet.** With `--simulate`, a contract call that the policy allows can also take tokens from the wallet, for example 200 usd along with 0.6 ETH. Unless that broke a rule, the form only said `Call … with 0.6 eth`. For a transaction, the form now lists what leaves the wallet in the simulation, a line per asset: assets of the policy with their `decimals`, other tokens in base units. If nothing does, it says that nothing leaves but the network fee. Either way, it then says what the simulation does not show: approvals that the transaction gives, ERC-1155 tokens, an NFT swapped for another of the same collection, and a token that does not report what leaves, like a wrapped coin when it is unwrapped. If the simulation reverted or failed, the form says so instead. It counts as failed if the node names something as a token that is not an address, so a node cannot write text into the form. Without `--simulate`, and for signatures, the form is as before.

- Library: `ApprovalRequest` has a new optional field `simulation`, as in `CheckResult`, so your own approver can show it too. It is missing for signatures, without a simulator, and when the simulator gives no result.

**A simulation failed when the native coin of a call came back in full.** This happened when a contract sent back all the native coin that came with the call, or when the wallet paid itself. Its balance of the native coin did not change, so `viemSimulator` took the node for one that does not trace native transfers, and the simulation failed. The policy then decided by `simulation.onUnavailable`. By default, it refused the transaction. With `ask`, a person decided without the simulation. With `allow`, the transaction was decided without the check of what the simulation sees leaving the wallet, so a contract that sent the coin back could also move tokens out of the wallet past that check. The MCP server did the same with `--simulate`. `viemSimulator` now looks in the logs of the node for the native coin leaving the wallet, not at the change of its balance. A node that logs none still fails the simulation, also if it logs the coin that comes back, which alone would look like a gain.

- To find out whether it happened to you, look in the audit log for the finding `simulation-unavailable` with `node did not trace native transfers` in its message. If your node traces native transfers, each of them was such a transaction. With `allow`, there is no such finding. Look instead for signed transactions that sent native coin (a `native-transfer`, or a `value` other than `"0"`) and have no `simulation`, and check in a block explorer what left the wallet.

**Approvals on NFT contracts**

- `setApprovalForAll` was allowed on any contract, as long as the operator was in the policy. The NFT contract must now be listed too: in `assets`, or in `contracts` with that function. Taking the right back is always allowed, as before.
- `approve(x, 0)` was always allowed, because it revokes a token allowance. But on an NFT contract it lets `x` take NFT 0. If the contract is not in `assets` and `x` is not in `recipients` or `contracts`, it is now checked like any other approval. To revoke such an allowance, list the token first. With `"perTx": "0"`, every transfer of it is over the limit.
- Known limit: on an NFT contract that is listed in `assets`, `approve(x, 0)` still passes for any `x`. Listing the contract in `contracts` instead avoids this.

## 0.1.2 (2026-12-21)

Security release. Everyone on 0.1.0 or 0.1.1 should update.

**Critical: native coin could be sent to any address.** `approve(x, 0)` is always allowed, so an approval can be revoked, but native value attached to that call was not checked at all. An agent could send any amount to any address this way, including through the MCP server. Native value on any token call now needs a listed recipient, or a contract with `allowValue`, and counts against limits.

**Signatures that pay were not fully checked.**

- EIP-3009 `TransferWithAuthorization` and `ReceiveWithAuthorization` (x402 payments), Permit2 witness transfers and DAI style permits are now checked for asset, amount and payee. Before, listing the token or Permit2 in `messages.typedDataDomains` was enough to sign them.
- These messages must match the standard struct definitions exactly. Before, an undeclared field could disguise an unlimited DAI permit as an approval of 0. Any other `Permit…` or EIP-3009 message is refused, whatever the policy lists. A Permit2 witness that names no payee follows `onViolation.unknownRecipient`.
- EIP-3009 payments and Permit2 transfers count against rolling windows and rate limits. Batch amounts of one asset are added up before `perTx` and `askAbove` apply.

**What is checked is what gets signed (library use).**

- Requests are copied before the check. Class instances are reduced to their own data fields.
- A `types.EIP712Domain` that does not describe the given domain is refused.
- A custom `serializer` is never passed to the signer, and is refused if it encodes anything but the standard transaction. Celo fee currency and zkSync EIP-712 transactions are therefore not supported.
- A `value` that is not a bigint is converted, so it cannot corrupt budget totals.

**Also fixed**

- Token calls with arguments that cannot be decoded are refused, even if the policy lists the function under `contracts`.
- Budget windows longer than 31 days are no longer forgotten early. Custom stores: honour the new `keepSeconds` on charges.
- Approval prompts show agent-supplied names on one line, so they cannot imitate the rest of the prompt.

## 0.1.1 (2026-12-19)

- Listing metadata for the official MCP Registry (`mcpName`, `server.json`). No code changes beyond the reported server version.

## 0.1.0 (2026-12-19)

First release.

- Policy-as-code in JSON with CAIP-2 chain ids: allowed chains, assets with per-transaction caps, approval thresholds and rolling windows, recipients, contracts and functions, rate limits, message rules. Default deny, fail closed.
- Decodes transfers, approvals, `setApprovalForAll`, EIP-2612 and Permit2 (including batches) from the final calldata or typed data.
- Optional `eth_simulateV1` check of the account's real balance changes.
- Atomic budget reservation with memory and file stores; human approval hook; hash-chained audit log.
- The guarded account never signs raw hashes or EIP-7702 authorizations.
- MCP server and `txfence` CLI: five tools, approvals through MCP elicitation, `verify-audit` command.
