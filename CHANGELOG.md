# Changelog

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
