import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { spawn, spawnSync, type ChildProcess } from 'node:child_process'
import { mkdtemp, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Client } from '@modelcontextprotocol/sdk/client/index.js'
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js'
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js'
import { ElicitRequestSchema } from '@modelcontextprotocol/sdk/types.js'
import { createPublicClient, defineChain, http, maxUint256, parseEther, type Address } from 'viem'
import { privateKeyToAccount } from 'viem/accounts'
import { createMcpServer } from '../src/mcp.js'
import { MemoryAuditLog } from '../src/index.js'

// Local anvil only, with its public test keys.
const hasAnvil = spawnSync('anvil', ['--version']).status === 0
const PORT = 19545 + Math.floor(Math.random() * 1000)
const RPC = `http://127.0.0.1:${PORT}`
const KEY = '0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d' // anvil account #1
const signer = privateKeyToAccount(KEY)
const FRIEND = '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC' as Address // anvil account #2
const STRANGER = '0x6666666666666666666666666666666666666666' as Address
const chain = defineChain({ id: 31337, name: 'anvil', nativeCurrency: { name: 'ETH', symbol: 'ETH', decimals: 18 }, rpcUrls: { default: { http: [RPC] } } })
const publicClient = createPublicClient({ chain, transport: http() })

const policy = {
  version: 1 as const,
  chains: ['eip155:31337'],
  assets: [{ id: 'eth', chain: 'eip155:31337', decimals: 18, perTx: parseEther('1').toString(), askAbove: parseEther('0.5').toString(), windows: [{ seconds: 3600, max: parseEther('5').toString() }] }],
  recipients: [{ address: FRIEND, label: 'friend' }],
}

type Elicit = (message: string) => { action: 'accept' | 'decline' | 'cancel'; content?: Record<string, unknown> }

async function connect(opts: { elicit?: Elicit; audit?: MemoryAuditLog } = {}) {
  const { server } = createMcpServer({ signer, policy, rpc: { 31337: RPC }, audit: opts.audit })
  const client = new Client({ name: 'test-agent', version: '1.0.0' }, { capabilities: opts.elicit ? { elicitation: { form: {} } } : {} })
  const prompts: string[] = []
  if (opts.elicit) {
    client.setRequestHandler(ElicitRequestSchema, async (req) => {
      const message = (req.params as { message: string }).message
      prompts.push(message)
      return opts.elicit!(message)
    })
  }
  const [a, b] = InMemoryTransport.createLinkedPair()
  await Promise.all([server.connect(a), client.connect(b)])
  const call = async (name: string, args: Record<string, unknown> = {}) => (await client.callTool({ name, arguments: args })) as { isError?: boolean; content: { text: string }[]; structuredContent?: any }
  return { client, call, prompts }
}

describe.skipIf(!hasAnvil)('MCP server', () => {
  let anvil: ChildProcess
  beforeAll(async () => {
    anvil = spawn('anvil', ['--port', String(PORT), '--silent'], { stdio: 'ignore' })
    for (let i = 0; i < 50; i++) {
      try {
        return void (await publicClient.getChainId())
      } catch {
        await new Promise((r) => setTimeout(r, 100))
      }
    }
    throw new Error('anvil did not start')
  })
  afterAll(() => anvil?.kill())

  it('lists its tools with read-only and destructive hints', async () => {
    const { client } = await connect()
    const { tools } = await client.listTools()
    expect(tools.map((t) => t.name).sort()).toEqual(['check_transaction', 'send_transaction', 'sign_message', 'sign_typed_data', 'wallet_info'])
    expect(tools.find((t) => t.name === 'wallet_info')?.annotations?.readOnlyHint).toBe(true)
    expect(tools.find((t) => t.name === 'send_transaction')?.annotations?.destructiveHint).toBe(true)
  })

  it('wallet_info shows address, balance, rules and remaining budget', async () => {
    const { call } = await connect()
    const info = (await call('wallet_info')).structuredContent
    expect(info.address).toBe(signer.address)
    expect(info.balances.eth).toBe('10000')
    expect(info.recipients[0]).toMatchObject({ label: 'friend' })
    expect(info.usage[0]).toMatchObject({ limit: 'eth', window: '3600s', left: '5 eth' })
  })

  it('sends an allowed payment and refuses a stranger without broadcasting', async () => {
    const { call } = await connect()
    const before = await publicClient.getBalance({ address: FRIEND })
    const sent = await call('send_transaction', { chainId: 31337, to: FRIEND, value: parseEther('0.1').toString() })
    expect(sent.isError).toBeFalsy()
    expect(sent.content[0].text).toMatch(/^Confirmed in block/)
    expect((await publicClient.getBalance({ address: FRIEND })) - before).toBe(parseEther('0.1'))

    const nonce = await publicClient.getTransactionCount({ address: signer.address })
    const refused = await call('send_transaction', { chainId: 31337, to: STRANGER, value: parseEther('0.1').toString() })
    expect(refused.isError).toBe(true)
    expect(refused.content[0].text).toContain('Refused by the wallet policy')
    expect(refused.structuredContent.findings.map((f: any) => f.code)).toContain('unknown-recipient')
    expect(await publicClient.getTransactionCount({ address: signer.address })).toBe(nonce)
  })

  it('asks the person through MCP elicitation, and respects the answer', async () => {
    const audit = new MemoryAuditLog()
    const yes = await connect({ audit, elicit: () => ({ action: 'accept', content: { approve: true } }) })
    const sent = await yes.call('send_transaction', { chainId: 31337, to: FRIEND, value: parseEther('0.8').toString() })
    expect(sent.isError).toBeFalsy()
    expect(yes.prompts[0]).toContain(`Send 0.8 eth to ${FRIEND.toLowerCase()}`)
    expect(yes.prompts[0]).toContain('above the approval threshold of 0.5 eth')
    expect(audit.entries.at(-1)).toMatchObject({ outcome: 'signed', approval: { approved: true, by: 'mcp-elicitation' } })

    const no = await connect({ elicit: () => ({ action: 'accept', content: { approve: false, note: 'too much today' } }) })
    const refused = await no.call('send_transaction', { chainId: 31337, to: FRIEND, value: parseEther('0.8').toString() })
    expect(refused.isError).toBe(true)
    expect(refused.content[0].text).toContain('too much today')

    const dismissed = await connect({ elicit: () => ({ action: 'cancel' }) })
    expect((await dismissed.call('send_transaction', { chainId: 31337, to: FRIEND, value: parseEther('0.8').toString() })).isError).toBe(true)
  })

  it('denies approval-needing requests when the client cannot ask a person', async () => {
    const { call } = await connect()
    const refused = await call('send_transaction', { chainId: 31337, to: FRIEND, value: parseEther('0.8').toString() })
    expect(refused.isError).toBe(true)
    expect(refused.content[0].text).toContain('no elicitation support')
  })

  it('check_transaction explains without signing or spending', async () => {
    const { call } = await connect()
    const nonce = await publicClient.getTransactionCount({ address: signer.address })
    const checked = await call('check_transaction', { chainId: 31337, to: STRANGER, value: parseEther('3').toString() })
    expect(checked.structuredContent.verdict).toBe('deny')
    expect(checked.content[0].text).toMatch(/^Refused: Send 3 eth to 0x6666/)
    expect(await publicClient.getTransactionCount({ address: signer.address })).toBe(nonce)
  })

  it('refuses permits to unknown spenders and plain messages', async () => {
    const { call } = await connect()
    const permit = await call('sign_typed_data', {
      domain: { name: 'Token', version: '1', chainId: 31337, verifyingContract: '0x3333333333333333333333333333333333333333' },
      types: {
        EIP712Domain: [{ name: 'name', type: 'string' }],
        Permit: [{ name: 'owner', type: 'address' }, { name: 'spender', type: 'address' }, { name: 'value', type: 'uint256' }, { name: 'nonce', type: 'uint256' }, { name: 'deadline', type: 'uint256' }],
      },
      primaryType: 'Permit',
      message: { owner: signer.address, spender: STRANGER, value: maxUint256.toString(), nonce: '0', deadline: '9999999999' },
    })
    expect(permit.isError).toBe(true)
    expect(permit.structuredContent.findings.map((f: any) => f.code)).toEqual(expect.arrayContaining(['unknown-asset', 'unknown-spender']))
    expect((await call('sign_message', { message: 'gm' })).isError).toBe(true)
  })

  it('runs as a stdio server from the command line', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'txfence-cli-'))
    await writeFile(join(dir, 'policy.json'), JSON.stringify(policy))
    const transport = new StdioClientTransport({
      command: process.execPath,
      args: ['--import', 'tsx', join(import.meta.dirname, '../src/cli.ts'), '--policy', join(dir, 'policy.json'), '--rpc', `31337=${RPC}`, '--state', join(dir, 'state'), '--approvals', 'none'],
      env: { ...process.env, TXFENCE_PRIVATE_KEY: KEY } as Record<string, string>,
      stderr: 'ignore',
    })
    const client = new Client({ name: 'cli-test', version: '1.0.0' })
    await client.connect(transport)
    const sent = (await client.callTool({ name: 'send_transaction', arguments: { chainId: 31337, to: FRIEND, value: '1000' } })) as any
    expect(sent.content[0].text).toMatch(/^Confirmed/)
    const refused = (await client.callTool({ name: 'send_transaction', arguments: { chainId: 31337, to: STRANGER, value: '1' } })) as any
    expect(refused.isError).toBe(true)
    await client.close()

    const verify = spawnSync(process.execPath, ['--import', 'tsx', join(import.meta.dirname, '../src/cli.ts'), 'verify-audit', '--state', join(dir, 'state')], { encoding: 'utf8' })
    expect(verify.stdout).toMatch(/^ok: 2 entries/)
  }, 30_000)
})
