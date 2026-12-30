import { formatUnits, isAddress, toFunctionSelector, zeroAddress, type Address } from 'viem'
import type { Intent } from './decode.js'
import { MAX_UINT160, MAX_UINT256, movesFunds } from './decode.js'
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

/**
 * How many findings of one kind, and how many entries of a list in a simulation, a person, the agent and the audit log get.
 * A contract can make a simulation show any number of them. All are checked, whatever is shown.
 */
export const SHOWN = 20

/** At most SHOWN findings of each code, in the same order. One more of that code says how many others there are, with the strictest verdict among them. */
export function fewer(findings: Finding[]): Finding[] {
  const byCode = new Map<string, Finding[]>()
  const kept = findings.filter((f) => {
    const same = byCode.get(f.code) ?? []
    byCode.set(f.code, same)
    return same.push(f) <= SHOWN
  })
  for (const [code, same] of byCode) {
    const others = same.slice(SHOWN)
    if (others.length) kept.push({ code, verdict: combine(others).verdict, message: `and ${others.length} more like this (${code})` })
  }
  return kept
}

type Lists = { changes: unknown[]; approvals?: unknown[]; unreadable?: unknown[] }

/** A simulation for the agent or the audit log: the first SHOWN of each list, and in `omitted` how many more there are. */
export function brief<T extends Lists>(simulation: T): T & { omitted?: { [list in keyof Lists]?: number } } {
  const short: Partial<Lists> = {}
  const omitted: { [list in keyof Lists]?: number } = {}
  for (const list of ['changes', 'approvals', 'unreadable'] as const) {
    const all = simulation[list]
    if (!all || all.length <= SHOWN) continue
    short[list] = all.slice(0, SHOWN)
    omitted[list] = all.length - SHOWN
  }
  return { ...simulation, ...short, ...(Object.keys(omitted).length ? { omitted } : {}) }
}

export function findAsset(policy: Policy, chain: string, token?: Address): AssetRule | undefined {
  const t = token?.toLowerCase()
  return policy.assets.find((a) => a.chain === chain && (t ? a.address === t : a.address === undefined))
}

const SET_APPROVAL_FOR_ALL = toFunctionSelector('setApprovalForAll(address,bool)')
const APPROVE = toFunctionSelector('approve(address,uint256)')

const isRecipient = (policy: Policy, chain: string, address: Address) =>
  policy.recipients.some((r) => r.address === address && (!r.chain || r.chain === chain))

const findContract = (policy: Policy, chain: string, address: Address) =>
  policy.contracts.find((c) => c.chain === chain && c.address === address)

/** The order in which tokens matter to the owner: the native coin, assets of the policy, contracts that it lists, then all others. */
export const tokenOrder = (policy: Policy, chain: string, token: Address): number => {
  const t = token.toLowerCase() as Address
  return t === NATIVE_PLACEHOLDER ? 0 : findAsset(policy, chain, t) ? 1 : findContract(policy, chain, t) ? 2 : 3
}

const label = (policy: Policy, chain: string, address: Address) =>
  policy.recipients.find((r) => r.address === address && (!r.chain || r.chain === chain))?.label ??
  findContract(policy, chain, address)?.label ??
  address

/** Text chosen by the agent, made safe to show a person: one line, no control or direction characters, bounded. */
export const safeText = (text: unknown, max = 80) => {
  const clean = String(text).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]+/gu, ' ')
  return clean.length > max ? `${clean.slice(0, max)}…` : clean
}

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

/** Native value sent along with a token call goes to the called contract, which must be allowed to receive it. */
function checkTokenCallValue(policy: Policy, chain: string, to: Address, value: bigint, findings: Finding[], spends: Spend[]) {
  if (value === 0n) return
  if (!isRecipient(policy, chain, to) && !findContract(policy, chain, to)?.allowValue) {
    findings.push({ code: 'unknown-recipient', verdict: policy.onViolation.unknownRecipient, message: `recipient ${to} of native value is not in the policy` })
  }
  checkNativeValue(policy, chain, value, findings, spends)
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
      checkTokenCallValue(policy, intent.chain, intent.token, intent.value, findings, spends)
      break
    }
    case 'token-approval': {
      const asset = findAsset(policy, intent.chain, intent.token)
      const unlimited = intent.amount >= MAX_UINT160 || intent.amount === MAX_UINT256
      if (intent.amount === 0n && intent.via === 'approve') {
        // On a token this revokes, which is always fine. On an NFT contract it lets the spender take NFT 0, unless that is the
        // zero address. Calldata does not show which of the two it is, so at least one side has to be in the policy.
        const unknownSpender = checkCounterparty(policy, intent.chain, intent.spender, 'spender')
        if (!asset && unknownSpender.length && intent.spender !== zeroAddress) {
          findings.push({ code: 'unknown-asset', verdict: policy.onViolation.unknownAsset, message: `token ${intent.token} is not an allowed asset; if it is an NFT contract, this lets the spender take NFT 0` }, ...unknownSpender)
        }
        // Native value sent along is still a payment.
        checkTokenCallValue(policy, intent.chain, intent.token, intent.value, findings, spends)
        break
      }
      if (!asset) {
        findings.push({ code: 'unknown-asset', verdict: policy.onViolation.unknownAsset, message: `token ${intent.token} is not an allowed asset` })
      } else if (unlimited && !policy.approvals.allowUnlimited) {
        findings.push({ code: 'unlimited-approval', verdict: 'deny', message: `unlimited ${intent.via} of ${asset.id} to ${label(policy, intent.chain, intent.spender)} is not allowed` })
      } else if (!unlimited || intent.via === 'permit2-transfer') {
        // allowUnlimited is about allowances. A payment always has to fit the limits.
        findings.push(...checkAmount(policy, asset, intent.amount, `Approval (${intent.via})`))
      }
      // A Permit2 transfer signature is spent once, so it is a payment: count it. Allowances are capped, not counted.
      if (asset && intent.via === 'permit2-transfer') spends.push({ asset: asset.id, amount: intent.amount })
      findings.push(...checkCounterparty(policy, intent.chain, intent.spender, 'spender'))
      if (intent.payTo !== undefined && (intent.payTo === null || !isRecipient(policy, intent.chain, intent.payTo))) {
        findings.push({ code: 'unknown-recipient', verdict: policy.onViolation.unknownRecipient, message: intent.payTo ? `recipient ${intent.payTo} is not in the policy` : 'the Permit2 witness does not say who gets paid' })
      }
      checkTokenCallValue(policy, intent.chain, intent.token, intent.value, findings, spends)
      break
    }
    case 'operator-approval': {
      if (intent.approved) {
        // The NFT contract has to be listed too: as an asset, or as a contract with this function.
        if (!findAsset(policy, intent.chain, intent.token) && !findContract(policy, intent.chain, intent.token)?.functions.includes(SET_APPROVAL_FOR_ALL)) {
          findings.push({ code: 'unknown-asset', verdict: policy.onViolation.unknownAsset, message: `token ${intent.token} is not an allowed asset` })
        }
        findings.push(...checkCounterparty(policy, intent.chain, intent.operator, 'operator'))
      }
      checkTokenCallValue(policy, intent.chain, intent.token, intent.value, findings, spends)
      break
    }
    case 'contract-call': {
      if (intent.invalidData) {
        findings.push({ code: 'invalid-calldata', verdict: 'deny', message: 'calldata is not whole bytes of hex (0x and an even number of digits), so what would be signed depends on the signer' })
        break
      }
      if (intent.malformed) findings.push({ code: 'malformed-token-call', verdict: 'deny', message: `arguments of token function ${intent.selector} cannot be decoded` })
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
      if (movesFunds(intent.primaryType)) {
        findings.push({ code: 'unreadable-permit', verdict: 'deny', message: `${safeText(intent.primaryType)} can move funds, but it does not match a format txfence can read` })
        break
      }
      if (intent.verifyingContract !== undefined && !isAddress(intent.verifyingContract, { strict: false })) {
        findings.push({ code: 'invalid-domain', verdict: 'deny', message: 'verifyingContract is not an address' })
        break
      }
      const allowed = policy.messages.typedDataDomains.some(
        (d) => d.chain === intent.chain && d.verifyingContract === intent.verifyingContract && (!d.name || d.name === intent.domainName),
      )
      if (!allowed) {
        findings.push({ code: 'typed-data-not-allowed', verdict: policy.messages.otherTypedData, message: `EIP-712 ${safeText(intent.primaryType)} for ${intent.verifyingContract ?? 'no contract'} on ${intent.chain ?? 'no chain'} is not allowed` })
      }
      break
    }
  }
  return combine(findings, spends)
}

/**
 * Evaluate every intent of one signature together. Amounts of the same asset are added up first,
 * so a batch cannot split one large payment into entries that each stay under the limit.
 */
export function evaluateSignature(policy: Policy, intents: Intent[], account: Address): Evaluation {
  const evals = intents.map((i) => evaluateIntent(policy, i, account))
  const findings = evals.flatMap((e) => e.findings)
  const totals = new Map<string, { amount: bigint; parts: number }>()
  for (const s of evals.flatMap((e) => e.spends)) {
    const t = totals.get(s.asset) ?? { amount: 0n, parts: 0 }
    totals.set(s.asset, { amount: t.amount + s.amount, parts: t.parts + 1 })
  }
  for (const [id, { amount, parts }] of totals) {
    if (parts > 1) findings.push(...checkAmount(policy, policy.assets.find((a) => a.id === id)!, amount, 'Batch total'))
  }
  return combine(findings, [...totals].map(([asset, { amount }]) => ({ asset, amount })))
}

/** Native coin in viem's traceAssetChanges output. */
export const NATIVE_PLACEHOLDER = '0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee'

export interface AssetChange {
  token: Address
  diff: bigint
  /** Which NFT or ERC-1155 token. Each one is netted on its own, so swapping an NFT for another of the same collection is two changes. Missing for the native coin and ERC-20 tokens. */
  id?: bigint
}

/**
 * What a simulation saw the signing account let others take, as it stands at the end of the transaction.
 * - `allowance`: an ERC-20 allowance of `amount`.
 * - `nft`: one NFT, `id`.
 * - `operator`: every NFT of the contract, ERC-721 or ERC-1155 (`setApprovalForAll`).
 * - `permit2`: an allowance at the Permit2 contract `permit2`, of `amount` until `expiration` (unix seconds).
 */
export type SimulatedApproval =
  | { kind: 'allowance'; token: Address; spender: Address; amount: bigint }
  | { kind: 'nft'; token: Address; spender: Address; id: bigint }
  | { kind: 'operator'; token: Address; spender: Address }
  | { kind: 'permit2'; token: Address; spender: Address; amount: bigint; expiration: number; permit2: Address }

/** Where Permit2 is. */
const PERMIT2 = '0x000000000022d473030f116ddee9f6b43ac78ba3'
/**
 * The contract that counts for the order of an approval: its token, also for one at Permit2. But any contract can log an
 * allowance like Permit2 does, for any token. So one at another contract takes the place of that contract.
 */
export const approvedAt = (a: SimulatedApproval): Address => (a.kind === 'permit2' && a.permit2.toLowerCase() !== PERMIT2 ? a.permit2 : a.token)

/**
 * Check simulated balance changes of the signing account.
 * Every outflow must be an allowed asset within its per-transaction limit, whatever the calldata claimed to do.
 * Returns findings plus the spends to count, merged with the decoded spends (largest wins per asset).
 */
export function evaluateEffects(policy: Policy, chain: string, changes: AssetChange[], decoded: Spend[]): { findings: Finding[]; spends: Spend[] } {
  const findings: Finding[] = []
  const merged = new Map<string, bigint>()
  for (const s of decoded) merged.set(s.asset, (merged.get(s.asset) ?? 0n) + s.amount)
  // What leaves, per token. NFTs and ERC-1155 tokens of one contract add up: one that comes in does not make up for one that leaves.
  const outflows = new Map<string, { token?: Address; out: bigint; ids: bigint[] }>()
  for (const change of changes) {
    if (change.diff >= 0n) continue
    const token = change.token.toLowerCase() === NATIVE_PLACEHOLDER ? undefined : (change.token.toLowerCase() as Address)
    const total = outflows.get(token ?? NATIVE_PLACEHOLDER) ?? { token, out: 0n, ids: [] }
    total.out += -change.diff
    if (change.id !== undefined) total.ids.push(change.id)
    outflows.set(token ?? NATIVE_PLACEHOLDER, total)
  }
  for (const { token, out, ids } of outflows.values()) {
    const asset = findAsset(policy, chain, token)
    if (!asset) {
      const which = ids.length ? ` (id ${ids.slice(0, SHOWN).join(', ')}${ids.length > SHOWN ? ` and ${ids.length - SHOWN} more` : ''})` : ''
      findings.push({ code: 'simulated-unknown-outflow', verdict: policy.onViolation.unknownAsset, message: `simulation shows ${out} of ${token ?? 'native coin'}${which} leaving the account, which is not an allowed asset` })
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

/** What a simulated approval lets someone do, in words for a person: `0x66… may spend up to 5 usd of token 0x77…`. */
export function describeApproval(approval: SimulatedApproval, asset?: AssetRule): string {
  switch (approval.kind) {
    case 'allowance':
    case 'permit2': {
      const { amount } = approval
      const most = amount >= MAX_UINT160 ? 'any amount' : `up to ${asset ? fmt(asset, amount) : `${amount} base unit${amount === 1n ? '' : 's'}`}`
      return `${approval.spender} may spend ${most} of token ${approval.token}${approval.kind === 'permit2' ? ` through Permit2 ${approval.permit2}` : ''}`
    }
    case 'nft':
      return `${approval.spender} may take NFT ${approval.id} of ${approval.token}`
    case 'operator':
      return `${approval.spender} may move every NFT of ${approval.token}`
  }
}

/** Whether the calldata itself gives this approval, so that it was checked with the intent. */
function inCalldata(intents: Intent[], approval: SimulatedApproval): boolean {
  return intents.some((i) => {
    if (i.kind === 'operator-approval') return approval.kind === 'operator' && i.approved && i.token === approval.token && i.operator === approval.spender
    if (i.kind !== 'token-approval' || (i.via !== 'approve' && i.via !== 'increaseAllowance') || i.token !== approval.token || i.spender !== approval.spender) return false
    // The intent was checked for its amount. An allowance can be more: increaseAllowance adds to one already there.
    // approve(x, n) on an NFT contract approves NFT n. NFT 0 was taken for a revoke, which only the simulation can tell apart.
    return (approval.kind === 'allowance' && approval.amount <= i.amount) || (approval.kind === 'nft' && i.via === 'approve' && i.amount === approval.id && approval.id !== 0n)
  })
}

/**
 * Check what a simulation saw the account let others take, with the rules for the same approval in calldata. The token must
 * be an allowed asset (an NFT contract may instead be in `contracts` with the function), the spender or operator a recipient
 * or contract, and an allowance within `approvals.allowUnlimited`, `perTx` and `askAbove`. One NFT counts as one. Approvals
 * that the calldata gives itself were checked with its intent and are left out, unless an allowance is more than the
 * intent's amount. Pure: no I/O.
 */
export function evaluateApprovals(policy: Policy, chain: string, approvals: SimulatedApproval[], intents: Intent[]): Finding[] {
  const findings: Finding[] = []
  for (const given of approvals) {
    const approval = { ...given, token: given.token.toLowerCase() as Address, spender: given.spender.toLowerCase() as Address }
    if (inCalldata(intents, approval)) continue
    const asset = findAsset(policy, chain, approval.token)
    const shows = `simulation shows that ${describeApproval(approval, asset)}`
    const unknownAsset: Finding = { code: 'unknown-asset', verdict: policy.onViolation.unknownAsset, message: `${shows}, but token ${approval.token} is not an allowed asset` }
    switch (approval.kind) {
      case 'allowance':
      case 'permit2':
        if (!asset) findings.push(unknownAsset)
        else if (approval.amount < MAX_UINT160) findings.push(...checkAmount(policy, asset, approval.amount, 'Simulated approval'))
        else if (!policy.approvals.allowUnlimited) findings.push({ code: 'unlimited-approval', verdict: 'deny', message: `${shows}, but unlimited approvals are not allowed` })
        break
      case 'nft':
        if (asset) findings.push(...checkAmount(policy, asset, 1n, 'Simulated approval'))
        else if (!findContract(policy, chain, approval.token)?.functions.includes(APPROVE)) findings.push(unknownAsset)
        break
      case 'operator':
        if (!asset && !findContract(policy, chain, approval.token)?.functions.includes(SET_APPROVAL_FOR_ALL)) findings.push(unknownAsset)
        break
    }
    if (!isRecipient(policy, chain, approval.spender) && !findContract(policy, chain, approval.spender)) {
      const role = approval.kind === 'operator' ? 'operator' : 'spender'
      findings.push({ code: `unknown-${role}`, verdict: policy.onViolation.unknownContract, message: `${shows}, but ${role} ${approval.spender} is not in the policy` })
    }
  }
  return findings
}
