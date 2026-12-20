import { bytesToHex, keccak256, type Address, type LocalAccount, type SignableMessage, type TransactionSerializable } from 'viem'
import { toAccount } from 'viem/accounts'
import { decodeTransaction, decodeTypedDataAll, type Intent } from './decode.js'
import { combine, evaluateEffects, evaluateIntent, fmt, type Finding, type Spend, type Verdict } from './evaluate.js'
import { parsePolicy, type Policy, type PolicyInput } from './policy.js'
import { MemoryBudgetStore, type BudgetStore, type Charge } from './budget.js'
import type { AuditRecord, AuditSink } from './audit.js'
import type { SimulationResult, Simulator } from './simulate.js'

export interface ApprovalRequest {
  method: 'signTransaction' | 'signTypedData' | 'signMessage'
  account: Address
  intents: Intent[]
  findings: Finding[]
}

export interface ApprovalResponse {
  approved: boolean
  /** Who approved, for the audit log. */
  by?: string
  note?: string
}

/** Ask a human. Must resolve; reject or time out on your side and the request is denied. */
export type Approver = (request: ApprovalRequest) => Promise<ApprovalResponse>

export class PolicyDenied extends Error {
  constructor(
    readonly findings: Finding[],
    readonly intents: Intent[],
  ) {
    super(`txfence denied: ${findings.filter((f) => f.verdict !== 'allow').map((f) => f.message).join('; ') || 'not allowed'}`)
    this.name = 'PolicyDenied'
  }
}

/**
 * viem wraps errors thrown while signing (e.g. in TransactionExecutionError). Walks the cause chain.
 * Returns the PolicyDenied, or undefined if the error came from somewhere else.
 */
export function findPolicyDenied(error: unknown): PolicyDenied | undefined {
  for (let e: any = error, depth = 0; e && depth < 10; e = e.cause, depth++) {
    if (e instanceof PolicyDenied || e?.name === 'PolicyDenied') return e as PolicyDenied
  }
  return undefined
}
export const isPolicyDenied = (error: unknown) => findPolicyDenied(error) !== undefined

export interface GuardOptions {
  policy: Policy | PolicyInput
  /** Rolling budgets. Share one store between agents to give them a shared budget. Default: in memory. */
  store?: BudgetStore
  /** Prefix for budget keys, so several policies can share a store without sharing budgets. */
  budgetScope?: string
  audit?: AuditSink
  /** Without an approver, anything that needs approval is denied. */
  approver?: Approver
  /** Check simulated balance changes, not just decoded calldata. */
  simulator?: Simulator
  now?: () => number
}

export interface CheckResult {
  verdict: Verdict
  intents: Intent[]
  findings: Finding[]
  spends: Spend[]
  simulation?: SimulationResult
}

type Signer = Pick<LocalAccount, 'address' | 'signTransaction' | 'signTypedData' | 'signMessage'>

export interface Fence {
  /** A viem account that signs only what the policy allows. Use it anywhere a LocalAccount works. */
  account: LocalAccount
  /** Dry run: decode, simulate and evaluate a transaction without signing or charging budgets. */
  check(tx: TransactionSerializable): Promise<CheckResult>
  /** How much of every rolling window and rate limit is used right now. */
  usage(): Promise<UsageLine[]>
  policy: Policy
}

export interface UsageLine {
  /** Asset id, or 'transactions' for rate limits. */
  limit: string
  seconds: number
  used: bigint
  max: bigint
}

/**
 * Put a policy in front of any viem account: a private key account, a KMS or HSM backed custom account,
 * or a provider's viem account (Turnkey, Privy, CDP, …). Raw hash signing and EIP-7702 authorizations
 * are not exposed: the guarded account cannot do them.
 */
export function createFence(inner: Signer, options: GuardOptions): Fence {
  const policy = parsePolicy(options.policy)
  const store = options.store ?? new MemoryBudgetStore()
  const scope = options.budgetScope ?? 'default'
  const now = options.now ?? Date.now
  const address = inner.address.toLowerCase() as Address

  const assetKey = (id: string) => `${scope}:asset:${id}`
  const rateKey = `${scope}:tx`

  async function evaluateTx(tx: TransactionSerializable): Promise<CheckResult> {
    const intent = decodeTransaction({ chainId: tx.chainId, to: tx.to ?? null, value: tx.value, data: tx.data })
    const intents = [intent]
    const base = evaluateIntent(policy, intent, address)
    const findings = [...base.findings]
    let spends = base.spends
    let simulation: SimulationResult | undefined

    if ('authorizationList' in tx && (tx as any).authorizationList?.length) {
      findings.push({ code: 'eip7702-authorization', verdict: 'deny', message: 'EIP-7702 delegation changes what this account is; it is never allowed through txfence' })
    }

    if (options.simulator && tx.to && base.verdict !== 'deny') {
      try {
        simulation = await options.simulator.simulate({ account: address, chainId: Number(tx.chainId), to: tx.to, value: tx.value ?? 0n, data: tx.data })
        if (simulation.reverted && policy.simulation.onRevert !== 'allow') {
          findings.push({ code: 'simulation-reverted', verdict: policy.simulation.onRevert, message: `simulation reverted${simulation.revertReason ? `: ${simulation.revertReason}` : ''}` })
        }
        const effects = evaluateEffects(policy, `eip155:${tx.chainId}`, simulation.changes, spends)
        findings.push(...effects.findings)
        spends = effects.spends
      } catch (error: any) {
        if (policy.simulation.onUnavailable !== 'allow') {
          findings.push({ code: 'simulation-unavailable', verdict: policy.simulation.onUnavailable, message: `simulation failed: ${error?.shortMessage ?? error?.message ?? error}` })
        }
      }
    }

    // Rolling windows and rate limits, read-only here; the atomic check happens in reserve().
    const t = now()
    for (const spend of spends) {
      const asset = policy.assets.find((a) => a.id === spend.asset)
      for (const w of asset?.windows ?? []) {
        const used = await store.used(assetKey(spend.asset), w.seconds, t)
        if (used + spend.amount > w.max) {
          findings.push({ code: 'over-window', verdict: policy.onViolation.overLimit, message: `${fmt(asset, spend.amount)} would bring the ${w.seconds}s total to ${fmt(asset, used + spend.amount)}, over ${fmt(asset, w.max)}` })
        }
      }
    }
    for (const r of policy.rateLimits) {
      const used = await store.used(rateKey, r.seconds, t)
      if (used + 1n > BigInt(r.maxTx)) {
        findings.push({ code: 'rate-limit', verdict: policy.onViolation.overLimit, message: `more than ${r.maxTx} transactions in ${r.seconds}s` })
      }
    }
    const { verdict } = combine(findings)
    return { verdict, intents, findings, spends, simulation }
  }

  function chargesFor(spends: Spend[], isTx: boolean, overrideWindows: boolean): Charge[] {
    const charges: Charge[] = spends.map((s) => ({
      key: assetKey(s.asset),
      amount: s.amount,
      windows: overrideWindows ? [] : (policy.assets.find((a) => a.id === s.asset)?.windows ?? []),
    }))
    if (isTx) charges.push({ key: rateKey, amount: 1n, windows: overrideWindows ? [] : policy.rateLimits.map((r) => ({ seconds: r.seconds, max: BigInt(r.maxTx) })) })
    return charges
  }

  async function log(record: Omit<AuditRecord, 'at' | 'account'>) {
    await options.audit?.append({ at: new Date(now()).toISOString(), account: address, ...record })
  }

  /** Shared path for every signing method: decide, ask if needed, charge, sign, log. */
  async function authorize<T extends string>(
    method: ApprovalRequest['method'],
    checked: CheckResult,
    isTx: boolean,
    sign: () => Promise<T>,
  ): Promise<T> {
    const { intents, spends, simulation } = checked
    const findings = [...checked.findings]
    let verdict = checked.verdict
    const sim = simulation ? { ran: true, reverted: simulation.reverted, changes: simulation.changes.map((c) => ({ token: c.token, diff: c.diff })) } : undefined
    let approval: ApprovalResponse | undefined

    if (verdict === 'ask') {
      if (!options.approver) {
        findings.push({ code: 'no-approver', verdict: 'deny', message: 'this needs human approval but no approver is configured' })
        verdict = 'deny'
      } else {
        try {
          approval = await options.approver({ method, account: address, intents, findings })
        } catch (error: any) {
          approval = { approved: false, note: `approver failed: ${error?.message ?? error}` }
        }
        if (!approval.approved) {
          findings.push({ code: 'approval-refused', verdict: 'deny', message: approval.note ?? 'a human refused this request' })
          verdict = 'deny'
        }
      }
    }
    if (verdict === 'deny') {
      await log({ method, intents, verdict: 'deny', findings, approval, outcome: 'denied', simulation: sim })
      throw new PolicyDenied(findings, intents)
    }

    // A human may approve going over a window; then record the charge without enforcing that window.
    const humanOverride = approval?.approved === true && findings.some((f) => f.code === 'over-window' || f.code === 'rate-limit')
    const reserved = await store.reserve(chargesFor(spends, isTx, humanOverride), now())
    if (!reserved.ok) {
      findings.push({ code: 'over-window', verdict: 'deny', message: `budget ${reserved.key} changed while deciding: ${reserved.used} + ${reserved.amount} is over ${reserved.max} in ${reserved.seconds}s` })
      await log({ method, intents, verdict: 'deny', findings, approval, outcome: 'denied', simulation: sim })
      throw new PolicyDenied(findings, intents)
    }

    try {
      const result = await sign()
      await log({ method, intents, verdict: checked.verdict, findings, approval, outcome: 'signed', result: keccak256(result as `0x${string}`), simulation: sim })
      return result
    } catch (error: any) {
      await store.release(reserved.id)
      await log({ method, intents, verdict: checked.verdict, findings, approval, outcome: 'error', error: String(error?.message ?? error), simulation: sim })
      throw error
    }
  }

  const account = toAccount({
    address: inner.address,
    async signTransaction(tx, opts) {
      const checked = await evaluateTx(tx)
      return authorize('signTransaction', checked, true, () => inner.signTransaction(tx, opts as any))
    },
    async signTypedData(td) {
      const intents = decodeTypedDataAll(td as any)
      const evals = intents.map((i) => evaluateIntent(policy, i, address))
      const checked = { ...combine(evals.flatMap((e) => e.findings), []), intents }
      return authorize('signTypedData', checked, false, () => inner.signTypedData(td as any))
    },
    async signMessage({ message }: { message: SignableMessage }) {
      const text = typeof message === 'string' ? message : typeof message.raw === 'string' ? message.raw : bytesToHex(message.raw)
      const intent: Intent = { kind: 'personal-message', message: text }
      const checked = { ...evaluateIntent(policy, intent, address), intents: [intent] }
      return authorize('signMessage', checked, false, () => inner.signMessage({ message }))
    },
  })

  async function usage(): Promise<UsageLine[]> {
    const t = now()
    const lines: UsageLine[] = []
    for (const asset of policy.assets)
      for (const w of asset.windows) lines.push({ limit: asset.id, seconds: w.seconds, used: await store.used(assetKey(asset.id), w.seconds, t), max: w.max })
    for (const r of policy.rateLimits) lines.push({ limit: 'transactions', seconds: r.seconds, used: await store.used(rateKey, r.seconds, t), max: BigInt(r.maxTx) })
    return lines
  }

  return { account, policy, check: evaluateTx, usage }
}
