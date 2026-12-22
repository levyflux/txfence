import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js'
import { z } from 'zod'
import {
  createPublicClient,
  createWalletClient,
  defineChain,
  erc20Abi,
  formatUnits,
  http,
  isAddress,
  isHex,
  type Address,
  type Chain,
  type Hex,
  type PublicClient,
  type TypedDataDefinition,
} from 'viem'
import * as knownChains from 'viem/chains'
import { createFence, findPolicyDenied, type ApprovalRequest, type Approver, type Fence, type GuardOptions } from './guard.js'
import { viemSimulator } from './simulate.js'
import { fmt, safeText, type Finding } from './evaluate.js'
import type { Intent } from './decode.js'
import type { AssetRule } from './policy.js'

type Signer = Parameters<typeof createFence>[0]

export interface McpOptions extends Omit<GuardOptions, 'approver' | 'simulator'> {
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
  /** Wait for the receipt after sending. Default true. */
  waitForReceipt?: boolean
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
  switch (intent.kind) {
    case 'native-transfer':
      return `Send ${fmt(asset(intent.chain), intent.amount)} to ${intent.to}`
    case 'token-transfer':
      return `Send ${fmt(asset(intent.chain, intent.token), intent.amount)} of token ${intent.token} to ${intent.to}${intent.from ? ` from ${intent.from}` : ''}${intent.via ? ' (signed authorization)' : ''}`
    case 'token-approval':
      return `Let ${intent.spender} spend up to ${fmt(asset(intent.chain, intent.token), intent.amount)} of token ${intent.token} (${intent.via})${intent.payTo ? `, to pay ${intent.payTo}` : intent.payTo === null ? ', final payee unknown' : ''}`
    case 'operator-approval':
      return `${intent.approved ? 'Let' : 'Stop letting'} ${intent.operator} move every NFT of ${intent.token}`
    case 'contract-call':
      return `Call ${intent.selector} on ${intent.to}${intent.value ? ` with ${fmt(asset(intent.chain), intent.value)}` : ''}`
    case 'contract-creation':
      return 'Deploy a new contract'
    case 'personal-message':
      return `Sign the message: ${safeText(intent.message, 200)}`
    case 'typed-data':
      return `Sign ${safeText(intent.primaryType)} for ${safeText(intent.domainName ?? 'unknown app')} (${intent.verifyingContract ?? 'no contract'})`
  }
}

const reasons = (findings: Finding[]) => findings.filter((f) => f.verdict !== 'allow').map((f) => `- ${f.message}`).join('\n')

const txInput = {
  chainId: z.number().int().positive().describe('EVM chain id, e.g. 196 for X Layer'),
  to: z.string().refine((v) => isAddress(v, { strict: false }), 'not an address').describe('Recipient or contract address'),
  value: z.string().regex(/^\d+$/).optional().describe('Native amount in base units (wei), as a decimal string. Default 0.'),
  data: z.string().refine((v) => isHex(v), 'not hex').optional().describe('Calldata, 0x-prefixed'),
}

/**
 * An MCP server that gives an agent a wallet with a policy in front of it.
 * The model can see, check and request; only what the policy allows gets signed.
 */
export function createMcpServer(options: McpOptions): { server: McpServer; fence: Fence } {
  const server = new McpServer({ name: 'txfence', version: '0.1.2' }, { capabilities: { tools: {} } })
  const publics = new Map<number, PublicClient>()
  const chains = new Map<number, Chain>()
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
    return { approved, by: 'mcp-elicitation', note: note ?? (approved ? undefined : `human ${result.action === 'accept' ? 'refused' : result.action + 'ed'}`) }
  }

  const approver = options.approvals === 'none' ? undefined : typeof options.approvals === 'function' ? options.approvals : elicit
  const fence = createFence(options.signer, {
    ...options,
    approver,
    simulator: options.simulate ? viemSimulator(Object.fromEntries(publics)) : undefined,
  })

  const ok = (text: string, structured?: Record<string, unknown>) => ({
    content: [{ type: 'text' as const, text }],
    ...(structured ? { structuredContent: JSON.parse(json(structured)) } : {}),
  })
  const refused = (error: unknown) => {
    const denied = findPolicyDenied(error)
    if (!denied) throw error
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

  server.registerTool(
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
        } catch (e: any) {
          balances[asset.id] = `unavailable: ${e?.shortMessage ?? e?.message}`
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

  server.registerTool(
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
      return ok(summary, { verdict: result.verdict, intents: result.intents, findings: result.findings, simulation: result.simulation })
    },
  )

  server.registerTool(
    'send_transaction',
    {
      title: 'Send a transaction',
      description: 'Sign and broadcast a transaction from this wallet. The policy decides from the calldata itself; requests it does not allow are refused, and some go to a human first.',
      inputSchema: txInput,
      annotations: { destructiveHint: true, openWorldHint: true },
    },
    async ({ chainId, to, value, data }) => {
      try {
        const { chain, publicClient, wallet } = client(chainId)
        const hash = await wallet.sendTransaction({ chain, to: to as Address, value: value ? BigInt(value) : 0n, data: data as Hex | undefined })
        if (options.waitForReceipt === false) return ok(`Sent: ${hash}`, { hash })
        const receipt = await publicClient.waitForTransactionReceipt({ hash, timeout: 120_000 })
        return ok(`${receipt.status === 'success' ? 'Confirmed' : 'Reverted'} in block ${receipt.blockNumber}: ${hash}`, { hash, status: receipt.status, blockNumber: receipt.blockNumber })
      } catch (error) {
        return refused(error)
      }
    },
  )

  server.registerTool(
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
      try {
        const { EIP712Domain: _ignored, ...types } = td.types
        const signature = await fence.account.signTypedData({ ...td, types } as unknown as TypedDataDefinition)
        return ok(signature, { signature })
      } catch (error) {
        return refused(error)
      }
    },
  )

  server.registerTool(
    'sign_message',
    {
      title: 'Sign a message',
      description: 'Sign a plain text message (EIP-191). Refused unless the policy allows it.',
      inputSchema: { message: z.string() },
      annotations: { destructiveHint: true },
    },
    async ({ message }) => {
      try {
        const signature = await fence.account.signMessage({ message })
        return ok(signature, { signature })
      } catch (error) {
        return refused(error)
      }
    },
  )

  return { server, fence }
}
