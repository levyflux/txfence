import { formatUnits, type Address } from 'viem'
import type { Intent } from './decode.js'
import { MAX_UINT160, MAX_UINT256 } from './decode.js'
import type { AssetRule, Policy } from './policy.js'

export type Verdict = 'allow' | 'ask' | 'deny'

export interface Finding {
  code: string
  verdict: Verdict
  message: string
}

/** An outflow that counts against an asset's rolling windows. */
export interface Spend {
  asset: string
  amount: bigint
}

export interface Evaluation {
  verdict: Verdict
  findings: Finding[]
  spends: Spend[]
}

const rank: Record<Verdict, number> = { allow: 0, ask: 1, deny: 2 }
export const worst = (a: Verdict, b: Verdict): Verdict => (rank[a] >= rank[b] ? a : b)

export function combine(findings: Finding[], spends: Spend[] = []): Evaluation {
  let verdict: Verdict = 'allow'
  for (const f of findings) verdict = worst(verdict, f.verdict)
  return { verdict, findings, spends }
}

export function findAsset(policy: Policy, chain: string, token?: Address): AssetRule | undefined {
  const t = token?.toLowerCase()
  return policy.assets.find((a) => a.chain === chain && (t ? a.address === t : a.address === undefined))
}

const isRecipient = (policy: Policy, chain: string, address: Address) =>
  policy.recipients.some((r) => r.address === address && (!r.chain || r.chain === chain))

const findContract = (policy: Policy, chain: string, address: Address) =>
  policy.contracts.find((c) => c.chain === chain && c.address === address)

const label = (policy: Policy, chain: string, address: Address) =>
  policy.recipients.find((r) => r.address === address && (!r.chain || r.chain === chain))?.label ??
  findContract(policy, chain, address)?.label ??
  address

/** "0.8 eth" when the asset declares decimals, otherwise base units. */
export const fmt = (asset: AssetRule | undefined, amount: bigint) =>
  asset?.decimals !== undefined ? `${formatUnits(amount, asset.decimals)} ${asset.id}` : `${amount}${asset ? ` ${asset.id}` : ''}`

/** Check one amount against an asset's per-transaction rules. Rolling windows are checked against the budget store. */
export function checkAmount(policy: Policy, asset: AssetRule, amount: bigint, what: string): Finding[] {
  const out: Finding[] = []
  if (asset.perTx !== undefined && amount > asset.perTx) {
    out.push({ code: 'over-per-tx', verdict: policy.onViolation.overLimit, message: `${what} of ${fmt(asset, amount)} is over the per-transaction limit of ${fmt(asset, asset.perTx)}` })
  } else if (asset.askAbove !== undefined && amount > asset.askAbove) {
    out.push({ code: 'above-ask-threshold', verdict: 'ask', message: `${what} of ${fmt(asset, amount)} is above the approval threshold of ${fmt(asset, asset.askAbove)}` })
  }
  return out
}

/** Spender or operator must be an allowlisted recipient or contract on this chain. */
function checkCounterparty(policy: Policy, chain: string, who: Address, role: string): Finding[] {
  if (isRecipient(policy, chain, who) || findContract(policy, chain, who)) return []
  return [{ code: `unknown-${role}`, verdict: policy.onViolation.unknownContract, message: `${role} ${who} is not in the policy` }]
}

/** Native value attached to any call is an outflow of the native asset. */
function checkNativeValue(policy: Policy, chain: string, value: bigint, findings: Finding[], spends: Spend[]) {
  if (value === 0n) return
  const native = findAsset(policy, chain)
  if (!native) {
    findings.push({ code: 'unknown-asset', verdict: policy.onViolation.unknownAsset, message: `native coin on ${chain} is not an allowed asset` })
    return
  }
  findings.push(...checkAmount(policy, native, value, 'Native value'))
  spends.push({ asset: native.id, amount: value })
}

/**
 * Static evaluation of a decoded intent against the policy.
 * Pure: no I/O, no clock. Rolling windows and rate limits are applied by the guard with the budget store.
 */
export function evaluateIntent(policy: Policy, intent: Intent, account: Address): Evaluation {
  const findings: Finding[] = []
  const spends: Spend[] = []
  const self = account.toLowerCase() as Address

  if ('chain' in intent && intent.chain && !policy.chains.includes(intent.chain)) {
    return combine([{ code: 'chain-not-allowed', verdict: 'deny', message: `chain ${intent.chain} is not in the policy` }])
  }

  switch (intent.kind) {
    case 'native-transfer': {
      if (!isRecipient(policy, intent.chain, intent.to) && !findContract(policy, intent.chain, intent.to)?.allowValue) {
        findings.push({ code: 'unknown-recipient', verdict: policy.onViolation.unknownRecipient, message: `recipient ${intent.to} is not in the policy` })
      }
      checkNativeValue(policy, intent.chain, intent.amount, findings, spends)
      break
    }
    case 'token-transfer': {
      const asset = findAsset(policy, intent.chain, intent.token)
      if (!asset) {
        findings.push({ code: 'unknown-asset', verdict: policy.onViolation.unknownAsset, message: `token ${intent.token} is not an allowed asset` })
      } else {
        findings.push(...checkAmount(policy, asset, intent.amount, 'Transfer'))
        // transferFrom pulling someone else's tokens still leaves through this account's signature: count it.
        spends.push({ asset: asset.id, amount: intent.amount })
      }
      if (!isRecipient(policy, intent.chain, intent.to)) {
        findings.push({ code: 'unknown-recipient', verdict: policy.onViolation.unknownRecipient, message: `recipient ${intent.to} is not in the policy` })
      }
      if (intent.from && intent.from !== self && intent.to === self) {
        // Pulling funds in is not an outflow of ours; keep the recipient check but drop the spend.
        spends.pop()
      }
      checkNativeValue(policy, intent.chain, intent.value, findings, spends)
      break
    }
    case 'token-approval': {
      const asset = findAsset(policy, intent.chain, intent.token)
      const unlimited = intent.amount >= MAX_UINT160 || intent.amount === MAX_UINT256
      if (intent.amount === 0n && intent.via === 'approve') break // revoking is always allowed
      if (!asset) {
        findings.push({ code: 'unknown-asset', verdict: policy.onViolation.unknownAsset, message: `token ${intent.token} is not an allowed asset` })
      } else if (unlimited) {
        if (!policy.approvals.allowUnlimited) {
          findings.push({ code: 'unlimited-approval', verdict: 'deny', message: `unlimited ${intent.via} of ${asset.id} to ${label(policy, intent.chain, intent.spender)} is not allowed` })
        }
      } else {
        findings.push(...checkAmount(policy, asset, intent.amount, `Approval (${intent.via})`))
      }
      findings.push(...checkCounterparty(policy, intent.chain, intent.spender, 'spender'))
      checkNativeValue(policy, intent.chain, intent.value, findings, spends)
      break
    }
    case 'operator-approval': {
      if (intent.approved) findings.push(...checkCounterparty(policy, intent.chain, intent.operator, 'operator'))
      checkNativeValue(policy, intent.chain, intent.value, findings, spends)
      break
    }
    case 'contract-call': {
      const contract = findContract(policy, intent.chain, intent.to)
      if (!contract) {
        findings.push({ code: 'unknown-contract', verdict: policy.onViolation.unknownContract, message: `contract ${intent.to} is not in the policy` })
      } else if (!contract.functions.includes(intent.selector)) {
        findings.push({ code: 'function-not-allowed', verdict: policy.onViolation.unknownContract, message: `function ${intent.selector} on ${contract.label ?? contract.address} is not allowed` })
      } else if (intent.value > 0n && !contract.allowValue) {
        findings.push({ code: 'value-not-allowed', verdict: 'deny', message: `${contract.label ?? contract.address} may not receive native value` })
      }
      checkNativeValue(policy, intent.chain, intent.value, findings, spends)
      break
    }
    case 'contract-creation':
      findings.push({ code: 'contract-creation', verdict: 'deny', message: 'deploying contracts is not allowed' })
      break
    case 'personal-message':
      if (policy.messages.personal !== 'allow') {
        findings.push({ code: 'personal-message', verdict: policy.messages.personal, message: 'signing a plain message needs approval under this policy' })
      }
      break
    case 'typed-data': {
      const allowed = policy.messages.typedDataDomains.some(
        (d) => d.chain === intent.chain && d.verifyingContract === intent.verifyingContract && (!d.name || d.name === intent.domainName),
      )
      if (!allowed) {
        findings.push({ code: 'typed-data-not-allowed', verdict: policy.messages.otherTypedData, message: `EIP-712 ${intent.primaryType} for ${intent.verifyingContract ?? 'no contract'} on ${intent.chain ?? 'no chain'} is not allowed` })
      }
      break
    }
  }
  return combine(findings, spends)
}

/** Native coin in viem's traceAssetChanges output. */
export const NATIVE_PLACEHOLDER = '0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee'

export interface AssetChange {
  token: Address
  diff: bigint
}

/**
 * Check simulated balance changes of the signing account.
 * Every outflow must be an allowed asset within its per-transaction limit, whatever the calldata claimed to do.
 * Returns findings plus the spends to count, merged with the decoded spends (largest wins per asset).
 */
export function evaluateEffects(policy: Policy, chain: string, changes: AssetChange[], decoded: Spend[]): { findings: Finding[]; spends: Spend[] } {
  const findings: Finding[] = []
  const merged = new Map<string, bigint>()
  for (const s of decoded) merged.set(s.asset, (merged.get(s.asset) ?? 0n) + s.amount)
  for (const change of changes) {
    if (change.diff >= 0n) continue
    const out = -change.diff
    const token = change.token.toLowerCase() === NATIVE_PLACEHOLDER ? undefined : (change.token.toLowerCase() as Address)
    const asset = findAsset(policy, chain, token)
    if (!asset) {
      findings.push({ code: 'simulated-unknown-outflow', verdict: policy.onViolation.unknownAsset, message: `simulation shows ${out} of ${token ?? 'native coin'} leaving the account, which is not an allowed asset` })
      continue
    }
    const already = merged.get(asset.id) ?? 0n
    if (out > already) {
      findings.push(...checkAmount(policy, asset, out, 'Simulated outflow'))
      merged.set(asset.id, out)
    }
  }
  return { findings, spends: [...merged].map(([asset, amount]) => ({ asset, amount })) }
}
