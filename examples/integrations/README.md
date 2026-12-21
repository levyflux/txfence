# txfence with agent frameworks

Runnable examples that put a txfence policy in front of the wallet of two popular agent frameworks. Everything runs on a throwaway local anvil chain with its public test keys.

| File | Framework | How it plugs in |
| --- | --- | --- |
| [agentkit.ts](agentkit.ts) | Coinbase AgentKit 0.10.4 | `new ViemWalletProvider(walletClient)` |
| [goat.ts](goat.ts) | GOAT SDK 0.5.0 | `getTools({ wallet: viem(walletClient) })` |

In both, `walletClient` is a normal viem wallet client built on `fence.account`. That is the only change.

```sh
# needs Foundry (anvil) and a build of txfence: run `npm ci && npm run build` in the repo root first
npm ci
npm run agentkit
npm run goat
npm test
```

Each example runs the same five requests: a payment to the treasury in ETH and in a test token (both allowed); a prompt-injected 5 ETH transfer, a token transfer to an attacker, and an approval for an attacker (all refused).

## Notes

- **AgentKit sends analytics.** Version 0.10.x posts the wallet address and chain id when a wallet provider is created, and the wallet address and action name on every action call, to `cca-lite.coinbase.com`. There is no opt-out. `blockAgentKitAnalytics()` in agentkit.ts answers those requests locally.
- **AgentKit 0.10.4's own dependencies conflict** (it pins `@solana/kit` 2.3.0 while its x402 dependency needs 8.x), so it fails to load even if you only use EVM. `package.json` here overrides `@solana/kit` to 8.x. AgentKit also needs `graphql` installed.
- **Both frameworks read tokens with multicall.** Anvil has no Multicall3, so [chain.ts](chain.ts) places a minimal one ([MiniMulticall3.sol](MiniMulticall3.sol)) at the canonical address. On real chains this isn't needed.
- **GOAT 0.5.0 pins viem 2.23.4 and zod 3.** txfence's account is a plain viem account object, so the two viem versions work together.
