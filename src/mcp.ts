import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js'
import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js'
import { z } from 'zod'
import {
  BaseError,
  createPublicClient,
  createWalletClient,
  defineChain,
  erc20Abi,
  formatUnits,
  http,
  HttpRequestError,
  isAddress,
  isHex,
  keccak256,
  TransactionReceiptNotFoundError,
  UnknownNodeError,
  WaitForTransactionReceiptTimeoutError,
  withRetry,
  type Address,
  type Chain,
  type Hex,
  type LocalAccount,
  type PublicClient,
  type ReplacementReturnType,
  type TypedDataDefinition,
} from 'viem'
import * as knownChains from 'viem/chains'
import { getNodeError } from 'viem/utils'
import { createFence, findPolicyDenied, type ApprovalRequest, type Approver, type Fence, type GuardOptions } from './guard.js'
import { viemSimulator } from './simulate.js'
import { brief, describeApproval, findAsset, fmt, NATIVE_PLACEHOLDER, safeText, SHOWN, type Finding } from './evaluate.js'
import { reason } from './reason.js'
import { doubt, signedBy, statusOf, timeUp } from './status.js'
import type { AuditEntry, AuditRecord } from './audit.js'
import type { Intent } from './decode.js'
import type { AssetRule } from './policy.js'

type Signer = Parameters<typeof createFence>[0]

export interface McpOptions extends Omit<GuardOptions, 'approver' | 'simulator' | 'secretUrls'> {
  /** The key or custom signer the fence protects. The agent never gets it. */
  signer: Signer
  /** JSON-RPC endpoint per chain id, used to send transactions, read balances and simulate. */
  rpc: Record<number, string>
  /** Simulate every transaction with eth_simulateV1 before signing. The RPC must support it. */
  simulate?: boolean
  /**
   * How to ask a human when the policy says `ask`:
   * - 'elicitation' (default): a form in the MCP client, shown to the person, not to the model.
   * - a function: your own channel (Slack, Telegram, …).
   * - 'none': everything that needs approval is denied.
   */
  approvals?: 'elicitation' | 'none' | Approver
  /** Wait for the receipt after sending, as long as the call can still be answered in time. Default true. */
  waitForReceipt?: boolean
}

/** Clients built on the official TypeScript SDK give up after this long by default, and then the agent never sees the hash. */
const CLIENT_GIVES_UP_MS = 60_000
/** Once a payment is signed, `send_transaction` answers at the latest this long after it was called, with or without a result. If it is signed late, the node gets a little longer. */
const ANSWER_WITHIN_MS = 55_000

/** Answers by which a node or a gateway turns a transaction down, besides those that viem has a name for. */
const REFUSED = /underpriced|exceeds block gas limit|oversized data|type not supported|tries to replace pending|txpool is full|rate limit|too many requests/i
/** Unknown method, invalid parameters, rejected, not supported, over the rate limit. */
const REFUSED_CODES = [-32601, -32602, -32003, -32004, -32005, -32007, 429]
const turnsDown = (e: any) =>
  REFUSED_CODES.includes(e?.code) || REFUSED.test(e?.details) || e?.status === 429 || (e instanceof HttpRequestError && e.status! >= 400 && e.status! < 500 && e.status !== 408)

/**
 * Whether a signed transaction may be out although sending it failed. Only a clear refusal rules that out: a lost
 * connection or a failing gateway says nothing about what the node did.
 */
async function mayBeOut(error: unknown, hash: Hex, node: PublicClient): Promise<boolean> {
  if (!(error instanceof BaseError)) return true
  if (/already known|\bknown transaction|already exists|already imported/i.test(error.details)) return true
  if (/nonce too low/i.test(error.details)) {
    // It may be this transaction that used the nonce: a gateway can send it twice, and the second time it is mined already.
    // Nodes behind one address are not always at the same block, so a missing receipt is looked up again, as often as viem does.
    const missing = (e: unknown) => e instanceof TransactionReceiptNotFoundError
    return withRetry(() => node.getTransactionReceipt({ hash }), { delay: ({ count }) => 200 << count, retryCount: 6, shouldRetry: ({ error }) => missing(error) }).then(() => true, (e) => !missing(e))
  }
  if (!((getNodeError(error, {}) as unknown) instanceof UnknownNodeError)) return false // viem knows the reason: insufficient funds, fee too low, …
  return !error.walk(turnsDown)
}

const json = (value: unknown) => JSON.stringify(value, (_k, v) => (typeof v === 'bigint' ? v.toString() : v), 2)

function chainFor(id: number, url: string): Chain {
  const known = Object.values(knownChains).find((c) => typeof c === 'object' && c !== null && 'id' in c && (c as Chain).id === id) as Chain | undefined
  const base = known ?? defineChain({ id, name: `chain ${id}`, nativeCurrency: { name: 'native', symbol: 'NATIVE', decimals: 18 }, rpcUrls: { default: { http: [url] } } })
  return { ...base, rpcUrls: { default: { http: [url] } } }
}

/** One line per intent, in words a person can approve or refuse. */
export function describeIntent(intent: Intent, assets: AssetRule[]): string {
  const asset = (chain: string, token?: string) => assets.find((a) => a.chain === chain && (token ? a.address === token.toLowerCase() : !a.address))
  /** Native coin that goes along with a call. The contract that is called gets it. */
  const coin = 'value' in intent && intent.value > 0n ? fmt(asset(intent.chain), intent.value) : ''
  /** After a sentence that says who gets tokens, `with` would read as if they got the coin too. */
  const andSend = (contract: Address) => (coin && `, and send ${coin} to ${contract}`)
  switch (intent.kind) {
    case 'native-transfer':
      return `Send ${fmt(asset(intent.chain), intent.amount)} to ${intent.to}`
    case 'token-transfer':
      return `Send ${fmt(asset(intent.chain, intent.token), intent.amount)} of token ${intent.token} to ${intent.to}${intent.from ? ` from ${intent.from}` : ''}${intent.via ? ' (signed authorization)' : ''}${andSend(intent.token)}`
    case 'token-approval':
      return `Let ${intent.spender} spend up to ${fmt(asset(intent.chain, intent.token), intent.amount)} of token ${intent.token} (${intent.via})${intent.payTo ? `, to pay ${intent.payTo}` : intent.payTo === null ? ', final payee unknown' : ''}${andSend(intent.token)}`
    case 'operator-approval':
      return `${intent.approved ? 'Let' : 'Stop letting'} ${intent.operator} move every NFT of ${intent.token}${andSend(intent.token)}`
    case 'contract-call':
      return `Call ${intent.selector} on ${intent.to}${coin && ` with ${coin}`}`
    case 'contract-creation':
      return `Deploy a new contract${coin && ` with ${coin}`}`
    case 'personal-message':
      return `Sign the message: ${safeText(intent.message, 200)}`
    case 'typed-data':
      return `Sign ${safeText(intent.primaryType)} for ${safeText(intent.domainName ?? 'unknown app')} (${intent.verifyingContract ?? 'no contract'})`
  }
}

const reasons = (findings: Finding[]) => findings.filter((f) => f.verdict !== 'allow').map((f) => `- ${f.message}`).join('\n')

/** A line for each of the first things, and how many more there are: nobody can check thousands of them. */
const lines = (things: string[]) => [...things.slice(0, SHOWN).map((t) => `• ${t}`), ...(things.length > SHOWN ? [`• and ${things.length - SHOWN} more`] : [])]

/** What the simulation cannot tell a person, as in the limits of the README. Without this, "nothing leaves" would sound like all is well. */
const UNSEEN = 'The simulation reads only standard token events (ERC-20, ERC-721, ERC-1155, Permit2). It does not show a token that leaves without reporting it, like a wrapped coin when it is unwrapped, nor other rights this transaction may give, such as owning a contract. On the chain, a contract can also do something else than in a simulation.'

/**
 * For the approval form of a transaction: what its simulation saw leave the wallet, a line per asset (per NFT or ERC-1155
 * token id), then what it lets others take later. The fence puts the native coin first, then assets of the policy, then other
 * tokens, which are in base units. Only what goes out: any token can claim to pay the wallet. A transaction that gets to a
 * person has been simulated, when the server simulates, unless that failed.
 */
function outflows(req: ApprovalRequest, policy: Fence['policy']): string[] {
  const { simulation, intents: [intent] } = req
  if (!simulation) return ['The simulation failed, so it does not show what would leave the wallet.']
  if (simulation.reverted) return ['The simulation reverted, so it does not show what would leave the wallet.']
  const chain = ('chain' in intent && intent.chain) || ''
  const out = simulation.changes
    .filter((c) => c.diff < 0n)
    .map((c) => {
      const token = c.token.toLowerCase() === NATIVE_PLACEHOLDER ? undefined : (c.token.toLowerCase() as Address)
      const asset = findAsset(policy, chain, token)
      const amount = -c.diff
      return c.id === undefined
        ? asset ? fmt(asset, amount) : `${amount} base unit${amount === 1n ? '' : 's'} of ${token ? `token ${token}` : 'the native coin'}`
        : `${amount === 1n ? (asset?.id ?? `token ${token}`) : asset ? fmt(asset, amount) : `${amount} of token ${token}`} #${c.id}`
    })
  const leaving = [...lines(out), ...lines((simulation.unreadable ?? []).map((token) => `an amount of token ${token} that the simulation cannot read`))]
  const given = lines((simulation.approvals ?? []).map((a) => describeApproval(a, findAsset(policy, chain, a.token.toLowerCase() as Address))))
  return [
    ...(leaving.length ? ['In a simulation, this leaves the wallet:', ...leaving] : simulation.nativeUnverified ? [] : ['In a simulation, nothing leaves the wallet but the network fee.']),
    ...(simulation.nativeUnverified ? ['The simulation may not show all native coin that leaves the wallet.'] : []),
    ...(given.length ? ['In a simulation, this lets others take from the wallet later:', ...given] : []),
    UNSEEN,
  ]
}

const txInput = {
  chainId: z.number().int().positive().describe('EVM chain id, e.g. 196 for X Layer'),
  to: z.string().refine((v) => isAddress(v, { strict: false }), 'not an address').describe('Recipient or contract address'),
  value: z.string().regex(/^\d+$/).optional().describe('Native amount in base units (wei), as a decimal string. Default 0.'),
  data: z.string().refine((v) => isHex(v) && v.length % 2 === 0, 'not whole bytes of hex (0x and an even number of digits)').optional().describe('Calldata: 0x and whole bytes of hex'),
}

/**
 * An MCP server that gives an agent a wallet with a policy in front of it.
 * The model can see, check and request; only what the policy allows gets signed.
 */
export function createMcpServer(options: McpOptions): { server: McpServer; fence: Fence } {
  const server = new McpServer({ name: 'txfence', version: '0.1.3' }, { capabilities: { tools: {} } })
  const publics = new Map<number, PublicClient>()
  const chains = new Map<number, Chain>()
  /** The transaction of each request that sent one, by the signal of the request. */
  const sent = new Map<AbortSignal, Hex>()
  /** Whether the agent gets, or got, an answer that names the transaction. It does not if its client gave up on the request. */
  const heardOf = (hash: Hex) => [...sent].some(([request, h]) => h === hash && !request.aborted)
  /** Transactions that were the result of a request whose agent has heard of it. Each one counts for only one request. */
  const reported = new Set<Hex>()
  for (const [id, url] of Object.entries(options.rpc)) {
    const chain = chainFor(Number(id), url)
    chains.set(chain.id, chain)
    publics.set(chain.id, createPublicClient({ chain, transport: http(url) }) as PublicClient)
  }

  const elicit: Approver = async (req: ApprovalRequest) => {
    if (!server.server.getClientCapabilities()?.elicitation) {
      return { approved: false, note: 'needs human approval, but this MCP client cannot ask (no elicitation support)' }
    }
    const result = await server.server.elicitInput({
      mode: 'form',
      message: [
        'An agent wants this wallet to sign:',
        ...req.intents.map((i) => `• ${describeIntent(i, fence.policy.assets)}`),
        '',
        ...(options.simulate && req.method === 'signTransaction' ? [...outflows(req, fence.policy), ''] : []),
        'The policy asks for your approval because:',
        reasons(req.findings),
      ].join('\n'),
      requestedSchema: {
        type: 'object',
        properties: {
          approve: { type: 'boolean', title: 'Approve', description: 'Sign this request' },
          note: { type: 'string', title: 'Note (optional)' },
        },
        required: ['approve'],
      },
    })
    const approved = result.action === 'accept' && result.content?.approve === true
    const note = typeof result.content?.note === 'string' && result.content.note ? result.content.note : undefined
    return { approved, by: 'mcp-elicitation', note: note ?? (approved ? undefined : `human ${{ accept: 'refused', decline: 'declined', cancel: 'canceled' }[result.action]}`) }
  }

  // `transaction_status` looks payments up in the audit log. If that cannot be read back, it knows them until a restart.
  const signed: AuditRecord[] = []
  const audit = {
    gap: options.audit?.read ? undefined : `This server has no audit log that it can read back, so it does not know what was signed before ${new Date().toISOString()} or by another server.`,
    async append(record: AuditRecord, opts?: { signal?: AbortSignal }) {
      const entry = await options.audit?.append(record, opts)
      if (audit.gap && record.outcome === 'signed') signed.push(record)
      return entry as AuditEntry // nobody looks at it here
    },
    read: async () => (await options.audit?.read?.()) ?? signed,
  }

  const approver = options.approvals === 'none' ? undefined : typeof options.approvals === 'function' ? options.approvals : elicit
  const urls = Object.values(options.rpc)
  const fence = createFence(options.signer, {
    ...options,
    audit,
    approver,
    simulator: options.simulate ? viemSimulator(Object.fromEntries(publics)) : undefined,
    secretUrls: urls,
  })

  const ok = (text: string, structured?: Record<string, unknown>) => ({
    content: [{ type: 'text' as const, text }],
    ...(structured ? { structuredContent: JSON.parse(json(structured)) } : {}),
  })
  const refused = (error: unknown, before = '') => {
    const denied = findPolicyDenied(error)
    if (!denied) return { isError: true, content: [{ type: 'text' as const, text: before + reason(error, urls) }] }
    return {
      isError: true,
      content: [{ type: 'text' as const, text: `Refused by the wallet policy. Do not retry this request in another form.\n${reasons(denied.findings)}` }],
      structuredContent: JSON.parse(json({ refused: true, findings: denied.findings })),
    }
  }
  const client = (chainId: number) => {
    const chain = chains.get(chainId)
    if (!chain) throw new Error(`no RPC configured for chain ${chainId}; configured: ${[...chains.keys()].join(', ') || 'none'}`)
    return { chain, publicClient: publics.get(chainId)!, wallet: createWalletClient({ account: fence.account, chain, transport: http(chain.rpcUrls.default.http[0]) }) }
  }
  /** Every tool is registered here. The SDK would give the agent the full text of an error, with the URL and the request. */
  const registerTool = ((name: string, config: any, run: (...args: any[]) => any) =>
    server.registerTool(name, config, async (...args: any[]) => {
      try {
        return await run(...args)
      } catch (error) {
        if (error instanceof McpError && error.code === ErrorCode.UrlElicitationRequired) throw error // the SDK tells the client which page to open
        return refused(error)
      }
    })) as typeof server.registerTool

  registerTool(
    'wallet_info',
    {
      title: 'Wallet and policy',
      description: 'Address of this wallet, its balances, what the policy allows, and how much of each budget is left. Call this before planning a payment.',
      annotations: { readOnlyHint: true },
    },
    async () => {
      const p = fence.policy
      const balances: Record<string, string> = {}
      for (const asset of p.assets) {
        const id = Number(asset.chain.split(':')[1])
        const pc = publics.get(id)
        if (!pc) continue
        try {
          const raw = asset.address
            ? await pc.readContract({ address: asset.address as Address, abi: erc20Abi, functionName: 'balanceOf', args: [fence.account.address] })
            : await pc.getBalance({ address: fence.account.address })
          balances[asset.id] = asset.decimals !== undefined ? formatUnits(raw, asset.decimals) : raw.toString()
        } catch (e) {
          balances[asset.id] = `unavailable: ${reason(e, urls)}`
        }
      }
      const usage = (await fence.usage()).map((u) => {
        const asset = p.assets.find((a) => a.id === u.limit)
        return { limit: u.limit, window: `${u.seconds}s`, used: asset ? fmt(asset, u.used) : String(u.used), max: asset ? fmt(asset, u.max) : String(u.max), left: asset ? fmt(asset, u.max - u.used > 0n ? u.max - u.used : 0n) : String(u.max - u.used) }
      })
      const info = {
        address: fence.account.address,
        chains: p.chains,
        balances,
        assets: p.assets.map((a) => ({ id: a.id, chain: a.chain, token: a.address ?? 'native', decimals: a.decimals, perTx: a.perTx !== undefined ? fmt(a, a.perTx) : undefined, needsApprovalAbove: a.askAbove !== undefined ? fmt(a, a.askAbove) : undefined })),
        recipients: p.recipients.map((r) => ({ address: r.address, label: r.label, chain: r.chain })),
        contracts: p.contracts.map((c) => ({ address: c.address, label: c.label, chain: c.chain, functions: c.functions, allowValue: c.allowValue })),
        usage,
        amountsAre: 'Tool inputs take amounts in base units (wei for 18 decimals).',
      }
      return ok(json(info), info)
    },
  )

  registerTool(
    'check_transaction',
    {
      title: 'Check a transaction',
      description: 'Dry run: would the policy sign this transaction? Signs nothing and spends no budget.',
      inputSchema: txInput,
      annotations: { readOnlyHint: true },
    },
    async ({ chainId, to, value, data }) => {
      const result = await fence.check({ chainId, to: to as Address, value: value ? BigInt(value) : 0n, data: data as Hex | undefined })
      const summary = `${result.verdict === 'allow' ? 'Allowed' : result.verdict === 'ask' ? 'Needs human approval' : 'Refused'}: ${result.intents.map((i) => describeIntent(i, fence.policy.assets)).join('; ')}${result.verdict === 'allow' ? '' : `\n${reasons(result.findings)}`}`
      return ok(summary, { verdict: result.verdict, intents: result.intents, findings: result.findings, simulation: result.simulation && brief(result.simulation) })
    },
  )

  registerTool(
    'send_transaction',
    {
      title: 'Send a transaction',
      description: 'Sign and broadcast a transaction from this wallet. The policy decides from the calldata itself; requests it does not allow are refused, and some go to a human first. If the result is unknown, or the call times out, the transaction may still go through: do not send it again unless transaction_status says that it was reverted or replaced.',
      inputSchema: txInput,
      annotations: { destructiveHint: true, openWorldHint: true },
    },
    async ({ chainId, to, value, data }, { signal }) => {
      const called = Date.now()
      let deadline = called + ANSWER_WITHIN_MS
      const left = () => Math.max(1, deadline - Date.now())
      const { chain, publicClient, wallet } = client(chainId)

      // Taken from the signed bytes, so it is known even if the node never answers.
      let hash: Hex | undefined
      let signedAt = 0
      let startClock = () => {}
      let clock: ReturnType<typeof setTimeout> | undefined
      const timeUp = new Promise<void>((resolve) => { startClock = () => { clock = setTimeout(resolve, left()) } })
      const account: LocalAccount = {
        ...fence.account,
        async signTransaction(tx: any, opts: any) {
          const signed = await fence.account.signTransaction(tx, { ...opts, signal })
          if (signal.aborted) throw new Error('the caller stopped waiting, so nothing was sent')
          hash = keccak256(signed)
          signedAt = Date.now()
          sent.set(signal, hash)
          // Signed late, for example because of a slow approval: the node gets half of the time that the client has left. If the
          // client is still there after the usual limit, it has a longer one, but nobody knows how long that is.
          const rest = called + CLIENT_GIVES_UP_MS - Date.now()
          deadline = Math.max(deadline, Date.now() + (rest > 0 ? rest / 2 : CLIENT_GIVES_UP_MS - ANSWER_WITHIN_MS))
          startClock()
          return signed
        },
      }

      let soFar = 'May have been sent'
      let problem: any
      // Not an error: the agent would take it for a failed payment, send it again and pay twice.
      const unknown = () => {
        const why = problem ? ` Reason: ${reason(problem, urls)}` : ''
        return ok(`${soFar}: ${hash}. It can still go through. Look it up with transaction_status, and do not send it again unless that says that it was reverted or replaced.${why}`, { hash, status: 'unknown' })
      }
      const send = async () => {
        try {
          await wallet.sendTransaction({ account, chain, to: to as Address, value: value ? BigInt(value) : 0n, data: data as Hex | undefined })
          soFar = 'Sent, but the result is not known yet'
        } catch (error) {
          problem = error
          if (!hash || !(await mayBeOut(error, hash, publicClient))) {
            sent.delete(signal) // for the agent it was not sent
            return refused(error, hash ? '' : 'Nothing was sent: ')
          }
        }
        if (options.waitForReceipt === false) return problem ? unknown() : ok(`Sent: ${hash}`, { hash })

        try {
          let other: ReplacementReturnType | undefined
          const { status, blockNumber, transactionHash: mined } = await publicClient.waitForTransactionReceipt({ hash: hash!, timeout: left(), onReplaced: (r) => { other = r } })
          // If another transaction used up the nonce, the receipt is that one's. It counts for this one only if it pays the same
          // and does not count for another request: the owner sped this one up in another wallet, or the agent asked again
          // because its client had given up on the first call.
          const equal = other?.reason === 'repriced'
          const counts = equal && !heardOf(mined)
          // If it was signed here, the agent asked again after its client had given up. Otherwise the owner may have paid it before.
          // Nothing may wait between the look at `reported` and the entry in it: an equal request can get here at the same time.
          const unsure = counts && status === 'success' && ![...sent.values()].includes(mined) && (await doubt(hash!, signedAt, mined, blockNumber, publicClient))
          if ((other && !counts) || reported.has(mined)) {
            const text = mined === hash // equal requests that get the same nonce and fee are one and the same transaction
              ? `Not executed a second time: ${hash}. An equal request has the same transaction, which is in block ${blockNumber} and counts only once`
              : `Not executed: ${hash}. ${equal ? 'An equal transaction for another request' : 'Another transaction from this wallet'} took its place in block ${blockNumber}: ${mined}`
            return ok(text, { hash, status: 'replaced', blockNumber, replacedBy: mined })
          }
          if (unsure) return ok(unsure, { hash, status: 'unknown' })
          if (!signal.aborted) reported.add(mined) // otherwise nobody hears this answer, and the agent may ask again
          const note = counts ? `. It took the place of ${hash}: same recipient, amount and data, different fee` : ''
          return ok(`${status === 'success' ? 'Confirmed' : 'Reverted'} in block ${blockNumber}: ${mined}${note}`, { hash: mined, status, blockNumber, ...(counts && { replaces: hash }) })
        } catch (error) {
          if (!(error instanceof WaitForTransactionReceiptTimeoutError)) problem ??= error
          return unknown()
        }
      }
      return Promise.race([send(), timeUp.then(unknown)]).finally(() => clearTimeout(clock))
    },
  )

  registerTool(
    'transaction_status',
    {
      title: 'Look up a sent transaction',
      description: 'What became of a transaction that this wallet signed: success, reverted, replaced (another transaction took its place), pending, or unknown. Only reverted and replaced mean that it was not paid and never will be. If they come with equalPayments, an equal payment was made or can still go through: send this one again only if you want to pay in addition to that. If they come with a warning, there may be an equal payment that the server does not know. While it is pending or unknown, it may have been paid or can still go through: do not send it again.',
      inputSchema: { hash: z.string().regex(/^0x[0-9a-fA-F]{64}$/, 'not a transaction hash').describe('The hash that send_transaction gave') },
      annotations: { readOnlyHint: true },
    },
    async ({ hash }) => {
      const noAnswer = (text: string) => ({ isError: true, content: [{ type: 'text' as const, text }] })
      const limit = new AbortController()
      const clock = setTimeout(() => limit.abort(new Error('there was no answer in time')), ANSWER_WITHIN_MS)
      const read = async () => signedBy(fence.account.address, await audit.read())
      try {
        const all = await Promise.race([read(), timeUp(limit.signal)])
        const tx = all.find((t) => t.hash === hash.toLowerCase())
        if (!tx) return noAnswer(`This wallet has no record of ${hash}. Check the hash. ${audit.gap ? `${audit.gap} ` : ''}This does not mean that it failed.`)
        const { text, problem, ...result } = await statusOf(tx, all, { read, gap: audit.gap, nodeOf: (chainId) => client(chainId).publicClient, stop: limit.signal })
        const why = problem ? ` Reason: ${reason(problem, urls)}` : ''
        const intent = { ...tx.intent, ...(tx.intent.amount !== undefined && { amount: BigInt(tx.intent.amount) }), ...(tx.intent.value !== undefined && { value: BigInt(tx.intent.value) }) } as Intent
        return ok(`${text}${why}\nSigned ${tx.at}: ${describeIntent(intent, fence.policy.assets)}`, { ...result, nonce: tx.nonce, signedAt: tx.at, intents: [intent] })
      } catch (error) {
        return noAnswer(`The audit log could not be read, so nothing is known about ${hash}. This does not mean that it failed. Reason: ${reason(error, urls)}`)
      } finally {
        clearTimeout(clock)
      }
    },
  )

  registerTool(
    'sign_typed_data',
    {
      title: 'Sign EIP-712 data',
      description: 'Sign EIP-712 typed data. Permits and Permit2 are checked as token approvals, EIP-3009 authorizations (x402 payments) as transfers; other messages only for domains the policy lists.',
      inputSchema: {
        domain: z.record(z.string(), z.unknown()),
        types: z.record(z.string(), z.array(z.object({ name: z.string(), type: z.string() }))),
        primaryType: z.string(),
        message: z.record(z.string(), z.unknown()),
      },
      annotations: { destructiveHint: true },
    },
    async (td) => {
      const { EIP712Domain: _ignored, ...types } = td.types
      const signature = await fence.account.signTypedData({ ...td, types } as unknown as TypedDataDefinition)
      return ok(signature, { signature })
    },
  )

  registerTool(
    'sign_message',
    {
      title: 'Sign a message',
      description: 'Sign a plain text message (EIP-191). Refused unless the policy allows it.',
      inputSchema: { message: z.string() },
      annotations: { destructiveHint: true },
    },
    async ({ message }) => {
      const signature = await fence.account.signMessage({ message })
      return ok(signature, { signature })
    },
  )

  return { server, fence }
}
