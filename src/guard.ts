import { bytesToHex, getTypesForEIP712Domain, keccak256, serializeTransaction, type Address, type LocalAccount, type SignableMessage, type TransactionSerializable } from 'viem'
import { toAccount } from 'viem/accounts'
import { decodeTransaction, decodeTypedDataAll, identify, type Intent } from './decode.js'
import { approvedAt, brief, combine, evaluateApprovals, evaluateEffects, evaluateIntent, evaluateSignature, fewer, fmt, tokenOrder, type Finding, type Spend, type Verdict } from './evaluate.js'
import { parsePolicy, type Policy, type PolicyInput } from './policy.js'
import { MemoryBudgetStore, type BudgetStore, type Charge } from './budget.js'
import { reason, redact } from './reason.js'
import type { AuditRecord, AuditSink } from './audit.js'
import type { SimulationResult, Simulator } from './simulate.js'

export interface ApprovalRequest {
  method: 'signTransaction' | 'signTypedData' | 'signMessage'
  account: Address
  intents: Intent[]
  /** As in `CheckResult`: at most 20 of each kind, and one more that counts the others. */
  findings: Finding[]
  /**
   * What the simulation of a transaction saw, as in `CheckResult`: net balance changes of this account, and what it lets
   * others take. Missing for signatures, without a simulator, and if the simulator gave no result. A contract can make these
   * lists as long as it likes, so show a person the first entries and how many more there are. What leaves comes before what
   * comes in, and the native coin and assets of the policy before other tokens.
   */
  simulation?: SimulationResult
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

/**
 * Sorted by `order` of the contract that each item is about. Where that is the same, the first item of each contract comes
 * before the second of any, so that many NFTs of one collection do not push another token out of the first ones.
 */
function sorted<T>(items: T[], about: (item: T) => Address, order: (contract: Address, item: T) => number): T[] {
  const turns = new Map<string, number>()
  return items
    .map((item) => {
      const contract = about(item).toLowerCase() as Address
      const at = order(contract, item)
      const turn = turns.get(`${at}:${contract}`) ?? 0
      turns.set(`${at}:${contract}`, turn + 1)
      return { item, at, turn }
    })
    .sort((a, b) => a.at - b.at || a.turn - b.turn)
    .map(({ item }) => item)
}

/**
 * Deep copy taken before the first await, so the caller cannot change a request between the check and the
 * signature. Only data survives: class instances become plain objects and functions are dropped, except the
 * `kzg` implementation blob transactions need.
 */
function snapshot<T>(v: T): T {
  if (Array.isArray(v)) return v.map(snapshot) as T
  if (v instanceof Uint8Array) return Uint8Array.from(v) as T
  if (typeof v === 'function') return undefined as T
  if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, k === 'kzg' ? x : snapshot(x)])) as T
  return v
}

/**
 * viem hashes only the domain fields named in `types.EIP712Domain`, when the caller supplies one. Returns the
 * message with the domain type derived from the domain itself, plus whether the caller's type was the same.
 * The type stays in, because signers that send the message elsewhere need it to serialize the domain.
 */
function normalizeTypedData(input: any): { td: any; sameDomain: boolean } {
  const { types: { EIP712Domain: declared, ...types } = {} as any, ...rest } = snapshot(input)
  const domain = { ...rest.domain }
  if (typeof domain.chainId === 'string' && /^\d+$/.test(domain.chainId)) domain.chainId = BigInt(domain.chainId)
  const derived = getTypesForEIP712Domain({ domain })
  const flat = (f: any) => JSON.stringify(f?.map?.((x: any) => [x?.name, x?.type]))
  return { td: { ...rest, domain, types: { EIP712Domain: derived, ...types } }, sameDomain: declared === undefined || flat(declared) === flat(derived) }
}

/** Chains like Base pass their own serializer, which gives the standard encoding for ordinary transactions. */
async function isStandardSerializer(tx: any, serializer: (tx: any) => unknown): Promise<boolean> {
  try {
    return (await serializer(snapshot(tx))) === serializeTransaction(tx)
  } catch {
    return false
  }
}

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
  /** URLs with a key in them, for example the one of your node. When something fails, they are hidden in findings and in the audit log, also in parts. A key of less than 8 characters is hidden only as a part of the whole path, not on its own. */
  secretUrls?: string[]
  now?: () => number
}

export interface CheckResult {
  verdict: Verdict
  intents: Intent[]
  /** At most 20 of each kind (`code`), and one more that counts the others. `verdict` is that of all of them. */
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

  /** Rolling windows and rate limits, read-only here; the atomic check happens in reserve(). */
  async function budgetFindings(spends: Spend[], countsAsTx: boolean): Promise<Finding[]> {
    const findings: Finding[] = []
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
    for (const r of countsAsTx ? policy.rateLimits : []) {
      const used = await store.used(rateKey, r.seconds, t)
      if (used + 1n > BigInt(r.maxTx)) {
        findings.push({ code: 'rate-limit', verdict: policy.onViolation.overLimit, message: `more than ${r.maxTx} transactions in ${r.seconds}s` })
      }
    }
    return findings
  }

  async function evaluateTx(tx: TransactionSerializable): Promise<CheckResult> {
    const intent = decodeTransaction({ chainId: tx.chainId, to: tx.to ?? null, value: tx.value, data: tx.data })
    const intents = [intent]
    const base = evaluateIntent(policy, intent, address)
    let findings = [...base.findings]
    let spends = base.spends
    let simulation: SimulationResult | undefined

    if ('authorizationList' in tx && (tx as any).authorizationList?.length) {
      findings.push({ code: 'eip7702-authorization', verdict: 'deny', message: 'EIP-7702 delegation changes what this account is; it is never allowed through txfence' })
    }

    if (options.simulator && tx.to && base.verdict !== 'deny') {
      const chain = `eip155:${tx.chainId}`
      // All that a simulation shows is checked. But a contract can make it show any number of tokens, and a person, the agent
      // and the audit log get only the first ones. So those that matter most come first.
      const order = (token: Address) => tokenOrder(policy, chain, token)
      try {
        simulation = await options.simulator.simulate({ account: address, chainId: Number(tx.chainId), to: tx.to, value: tx.value ?? 0n, data: tx.data })
        if (simulation.revertReason) simulation = { ...simulation, revertReason: redact(simulation.revertReason, options.secretUrls) }
        if (simulation.nativeUnverified) simulation = { ...simulation, nativeUnverified: redact(simulation.nativeUnverified, options.secretUrls) }
        if (simulation.reverted && policy.simulation.onRevert !== 'allow') {
          findings.push({ code: 'simulation-reverted', verdict: policy.simulation.onRevert, message: `simulation reverted${simulation.revertReason ? `: ${simulation.revertReason}` : ''}` })
        }
        if (simulation.unreadable) simulation = { ...simulation, unreadable: sorted(simulation.unreadable, (token) => token, order) }
        // What the simulation cannot tell is decided as if it had failed, but the rest is still checked.
        if (policy.simulation.onUnavailable !== 'allow') {
          if (simulation.nativeUnverified) {
            findings.push({ code: 'simulation-unavailable', verdict: policy.simulation.onUnavailable, message: `simulation cannot tell all native coin that leaves the account: ${simulation.nativeUnverified}` })
          }
          for (const token of simulation.unreadable ?? []) {
            findings.push({ code: 'simulation-unreadable', verdict: policy.simulation.onUnavailable, message: `simulation cannot read the tokens that ${token} logs leaving the account` })
          }
        }
        simulation = { ...simulation, changes: sorted(simulation.changes, (c) => c.token, (token, c) => order(token) + (c.diff < 0n ? 0 : 4)) }
        const effects = evaluateEffects(policy, chain, simulation.changes, spends)
        findings = findings.concat(effects.findings)
        spends = effects.spends
        if (simulation.approvals) {
          simulation = { ...simulation, approvals: sorted(simulation.approvals, approvedAt, order) }
          findings = findings.concat(evaluateApprovals(policy, chain, simulation.approvals!, intents))
        }
      } catch (error: any) {
        if (policy.simulation.onUnavailable !== 'allow') {
          findings.push({ code: 'simulation-unavailable', verdict: policy.simulation.onUnavailable, message: `simulation failed: ${reason(error, options.secretUrls)}` })
        }
      }
    }

    findings.push(...(await budgetFindings(spends, true)))
    const { verdict } = combine(findings)
    return { verdict, intents, findings: fewer(findings), spends, simulation }
  }

  function chargesFor(spends: Spend[], isTx: boolean, overrideWindows: boolean): Charge[] {
    const charges: Charge[] = spends.map((s) => ({
      key: assetKey(s.asset),
      amount: s.amount,
      windows: overrideWindows ? [] : (policy.assets.find((a) => a.id === s.asset)?.windows ?? []),
      keepSeconds: Math.max(0, ...(policy.assets.find((a) => a.id === s.asset)?.windows ?? []).map((w) => w.seconds)),
    }))
    if (isTx) charges.push({ key: rateKey, amount: 1n, keepSeconds: Math.max(0, ...policy.rateLimits.map((r) => r.seconds)), windows: overrideWindows ? [] : policy.rateLimits.map((r) => ({ seconds: r.seconds, max: BigInt(r.maxTx) })) })
    return charges
  }

  async function log(record: Omit<AuditRecord, 'at' | 'account'>, signal?: AbortSignal) {
    await options.audit?.append({ at: new Date(now()).toISOString(), account: address, ...record }, { signal })
  }

  /** Shared path for every signing method: decide, ask if needed, charge, sign, log. */
  async function authorize<T extends string>(
    method: ApprovalRequest['method'],
    checked: CheckResult,
    isTx: boolean,
    sign: () => Promise<T>,
    signal?: AbortSignal,
  ): Promise<T> {
    const { intents, spends, simulation } = checked
    const findings = [...checked.findings]
    let verdict = checked.verdict
    const seen = simulation && brief(simulation)
    const sim = seen
      ? {
          ran: true,
          reverted: seen.reverted,
          changes: seen.changes.map((c) => ({ token: c.token, ...(c.id !== undefined && { id: c.id }), diff: c.diff })),
          ...(seen.approvals && { approvals: seen.approvals }),
          ...(seen.unreadable && { unreadable: seen.unreadable }),
          ...(seen.omitted && { omitted: seen.omitted }),
          ...(seen.nativeUnverified && { nativeUnverified: seen.nativeUnverified }),
        }
      : undefined
    let approval: ApprovalResponse | undefined

    if (verdict === 'ask') {
      if (!options.approver) {
        findings.push({ code: 'no-approver', verdict: 'deny', message: 'this needs human approval but no approver is configured' })
        verdict = 'deny'
      } else {
        try {
          approval = await options.approver({ method, account: address, intents, findings, ...(simulation && { simulation }) })
        } catch (error: any) {
          approval = { approved: false, note: `approver failed: ${reason(error, options.secretUrls)}` }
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
      await log({ method, intents, verdict: checked.verdict, findings, approval, outcome: 'signed', result: keccak256(result as `0x${string}`), ...(method === 'signTransaction' && identify(result as `0x${string}`)), simulation: sim }, signal)
      return result
    } catch (error: any) {
      await store.release(reserved.id)
      await log({ method, intents, verdict: checked.verdict, findings, approval, outcome: 'error', error: reason(error, options.secretUrls), simulation: sim })
      throw error
    }
  }

  const account = toAccount({
    address: inner.address,
    async signTransaction(input, opts?: { serializer?: (tx: any) => unknown; signal?: AbortSignal }) {
      const tx = snapshot(input) as any
      if (tx.value !== undefined) tx.value = BigInt(tx.value)
      let checked = await evaluateTx(tx)
      if (opts?.serializer && !(await isStandardSerializer(tx, opts.serializer))) {
        const findings: Finding[] = [...checked.findings, { code: 'custom-serializer', verdict: 'deny', message: 'the serializer encodes something other than the standard transaction that was checked' }]
        checked = { ...checked, findings, verdict: 'deny' }
      }
      // The serializer decides which bytes get signed, so the caller's is never passed on.
      return authorize('signTransaction', checked, true, async () => {
        // An approval, a slow node or the signer can outlast the caller. It may ask again by then, so this one must not pay as well.
        if (opts?.signal?.aborted) throw new Error('the caller stopped waiting, so nothing was signed')
        const signed = await inner.signTransaction(tx)
        if (opts?.signal?.aborted) throw new Error('the caller stopped waiting, so the signature was dropped')
        return signed
      }, opts?.signal)
    },
    async signTypedData(input) {
      const { td, sameDomain } = normalizeTypedData(input)
      const intents = decodeTypedDataAll(td)
      const { findings, spends } = evaluateSignature(policy, intents, address)
      // A signature that pays someone uses up budgets and rate limits like a transaction does.
      const isPayment = intents.some((i) => i.kind === 'token-transfer' || (i.kind === 'token-approval' && i.via === 'permit2-transfer'))
      if (!sameDomain) findings.push({ code: 'domain-mismatch', verdict: 'deny', message: 'types.EIP712Domain does not describe the domain that was given' })
      findings.push(...(await budgetFindings(spends, isPayment)))
      const checked = { ...combine(findings, spends), intents }
      return authorize('signTypedData', checked, isPayment, () => inner.signTypedData(td))
    },
    async signMessage(input: { message: SignableMessage }) {
      const { message } = snapshot(input)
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
