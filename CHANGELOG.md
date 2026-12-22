# Changelog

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
