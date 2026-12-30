import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { spawn, spawnSync, type ChildProcess } from 'node:child_process'
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Client } from '@modelcontextprotocol/sdk/client/index.js'
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js'
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js'
import { ElicitRequestSchema, ErrorCode, McpError, UrlElicitationRequiredError } from '@modelcontextprotocol/sdk/types.js'
import { createPublicClient, createWalletClient, defineChain, encodeAbiParameters, encodeFunctionData, http, keccak256, maxUint256, parseAbi, parseEther, toHex, type Address, type Hex } from 'viem'
import { privateKeyToAccount } from 'viem/accounts'
import { anvil as knownAnvil } from 'viem/chains'
import { createMcpServer, describeIntent, type McpOptions } from '../src/mcp.js'
import { FileAuditLog, MemoryAuditLog, verifyAuditLog, viemSimulator } from '../src/index.js'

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
Object.assign(knownAnvil, { blockTime: 1000 }) // the server then looks for new blocks every 0.5 s instead of every 4 s

const policy = {
  version: 1 as const,
  chains: ['eip155:31337'],
  assets: [{ id: 'eth', chain: 'eip155:31337', decimals: 18, perTx: parseEther('1').toString(), askAbove: parseEther('0.5').toString(), windows: [{ seconds: 3600, max: parseEther('5').toString() }] }],
  recipients: [{ address: FRIEND, label: 'friend' }],
}

type Answer = { action: 'accept' | 'decline' | 'cancel'; content?: Record<string, unknown> }
type Elicit = (message: string) => Answer | Promise<Answer>

/** What a node answers to eth_simulateV1 when the transaction gives `call`. The balance of the wallet is read before and after it. */
function simulated(call: Record<string, unknown>, before = 1n, after = before) {
  const balance = (wei: bigint) => ({ status: '0x1', returnData: `0x${wei.toString(16).padStart(64, '0')}`, gasUsed: '0x0', logs: [] })
  return [{ calls: [balance(before), call, balance(after)] }]
}

async function connect({ elicit, ...opts }: Partial<McpOptions> & { elicit?: Elicit } = {}) {
  const { server } = createMcpServer({ signer, policy, rpc: { 31337: RPC }, ...opts })
  const client = new Client({ name: 'test-agent', version: '1.0.0' }, { capabilities: elicit ? { elicitation: { form: {} } } : {} })
  const prompts: string[] = []
  if (elicit) {
    client.setRequestHandler(ElicitRequestSchema, async (req) => {
      const message = (req.params as { message: string }).message
      prompts.push(message)
      return elicit(message)
    })
  }
  const [a, b] = InMemoryTransport.createLinkedPair()
  await Promise.all([server.connect(a), client.connect(b)])
  const call = async (name: string, args: Record<string, unknown> = {}, options?: { timeout?: number; signal?: AbortSignal }) => (await client.callTool({ name, arguments: args }, undefined, options)) as { isError?: boolean; content: { text: string }[]; structuredContent?: any }
  return { client, call, prompts }
}

describe.skipIf(!hasAnvil)('MCP server', () => {
  let anvil: ChildProcess
  beforeAll(async () => {
    anvil = spawn('anvil', ['--port', String(PORT), '--silent'], { stdio: 'ignore' })
    for (let i = 0; i < 50; i++) {
      try {
        // Its clock can be a second slow, and then a block would seem older than a payment that was signed just before.
        return void (await publicClient.request({ method: 'evm_increaseTime', params: [60] } as any))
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
    expect(tools.map((t) => t.name).sort()).toEqual(['check_transaction', 'send_transaction', 'sign_message', 'sign_typed_data', 'transaction_status', 'wallet_info'])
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

  it('sends nothing if the audit log is locked, says so, and pays once it is free', async () => {
    const path = join(await mkdtemp(join(tmpdir(), 'txfence-locked-')), 'audit.jsonl')
    await mkdir(`${path}.lock`)
    await writeFile(join(`${path}.lock`, '1-0123456789abcdef-x'), '') // of a server in another container
    const { call } = await connect({ audit: new FileAuditLog(path, { lockTimeoutMs: 200 }) })
    const payment = { chainId: 31337, to: FRIEND, value: '5' }
    const requests = vi.spyOn(globalThis, 'fetch')
    expect(await call('send_transaction', payment)).toMatchObject({ isError: true, content: [{ text: `Nothing was sent: txfence: audit log is locked by another server (${path}.lock). The owner should stop that server if it hangs, or remove the lock if there is none.` }] })
    expect(requests.mock.calls.filter(([, init]) => String(init?.body).includes('eth_sendRawTransaction'))).toEqual([])
    requests.mockRestore()
    expect((await call('wallet_info')).structuredContent.usage[0].left).toBe('5 eth')
    await rm(`${path}.lock`, { recursive: true })
    expect((await call('send_transaction', payment)).content[0].text).toMatch(/^Confirmed/)
    expect(await verifyAuditLog(path)).toMatchObject({ ok: true, entries: 1 })
  })

  describe('when another transaction takes the place of a payment', () => {
    const node = (method: string, params: unknown[] = []) => publicClient.request({ method, params } as any)
    beforeEach(() => node('evm_setAutomine', [false]))
    afterEach(() => {
      vi.useRealTimers()
      vi.restoreAllMocks()
      return node('evm_setAutomine', [true])
    })
    /** From now on, the time of the next blocks is before the time here. */
    const clockAhead = () => vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + 3_600_000 })

    async function wallet() {
      const audit = new MemoryAuditLog()
      const { call } = await connect({ audit })
      /** Pays 5 wei. Returns once the server has seen the payment waiting to be mined: only then it looks for the receipt a second time. */
      const pay = async () => {
        const requests = vi.spyOn(globalThis, 'fetch')
        const n = audit.entries.length
        const answer = call('send_transaction', { chainId: 31337, to: FRIEND, value: '5' })
        const asked = (method: string) => requests.mock.calls.map(([, init]) => JSON.parse(String(init?.body))).filter((r) => r.method === method)
        await expect.poll(() => asked('eth_getTransactionReceipt').filter((r) => r.params[0] === audit.entries[n]?.result).length, { timeout: 10_000 }).toBe(2)
        const [raw] = asked('eth_sendRawTransaction')[0].params as [Hex]
        requests.mockRestore()
        return { hash: keccak256(raw), raw, answer }
      }
      return { call, pay }
    }

    it.each([
      { how: 'cancels', by: { to: signer.address, value: 0n }, says: /^Not executed/, paid: 0n, result: (own: string, other: string) => ({ hash: own, status: 'replaced', replacedBy: other }) },
      { how: 'speeds up', by: { to: FRIEND, value: 5n }, says: /^Confirmed/, paid: 5n, result: (own: string, other: string) => ({ hash: other, status: 'success', replaces: own }) },
    ])('tells the truth if the owner $how a payment in another wallet', async ({ by, says, paid, result }) => {
      const { pay } = await wallet()
      const nonce = await publicClient.getTransactionCount({ address: signer.address })
      const before = await publicClient.getBalance({ address: FRIEND })
      const { hash, answer } = await pay()
      const fee = (await publicClient.estimateFeesPerGas()).maxFeePerGas * 10n
      const other = await createWalletClient({ account: signer, chain, transport: http() }).sendTransaction({ ...by, nonce, maxFeePerGas: fee, maxPriorityFeePerGas: fee })
      await node('evm_mine')
      const { content, structuredContent } = await answer
      expect((await publicClient.getBalance({ address: FRIEND })) - before).toBe(paid)
      expect(content[0].text).toMatch(says)
      expect(content[0].text).toContain(other)
      expect(structuredContent).toMatchObject(result(hash, other))
    }, 20_000)

    it('does not confirm a payment if an equal one from another wallet took its place, but in a block that is older', async () => {
      clockAhead() // or the owner had paid that before, and the node was behind and gave the nonce again
      const { pay } = await wallet()
      const nonce = await publicClient.getTransactionCount({ address: signer.address })
      const { hash, answer } = await pay()
      const fee = (await publicClient.estimateFeesPerGas()).maxFeePerGas * 10n
      const other = await createWalletClient({ account: signer, chain, transport: http() }).sendTransaction({ to: FRIEND, value: 5n, nonce, maxFeePerGas: fee, maxPriorityFeePerGas: fee })
      await node('evm_mine')
      const { content, structuredContent } = await answer
      expect(content[0].text).toMatch(/^Not known/)
      expect(content[0].text).toContain(other)
      expect(structuredContent).toEqual({ hash, status: 'unknown' })
    }, 20_000)

    it('confirms only one of two equal payments that got the same nonce', async () => {
      const { pay } = await wallet()
      const before = await publicClient.getBalance({ address: FRIEND })
      const first = await pay()
      await node('anvil_dropAllTransactions') // a node that has not heard of the first payment gives its nonce away again
      await node('evm_mine') // and the fee changes
      const second = await pay()
      await node('evm_mine')
      const [a, b] = await Promise.all([first.answer, second.answer])
      expect((await publicClient.getBalance({ address: FRIEND })) - before).toBe(5n)
      expect(a.content[0].text).toMatch(/^Not executed.* An equal transaction/)
      expect(a.structuredContent).toMatchObject({ hash: first.hash, status: 'replaced', replacedBy: second.hash })
      expect(b.content[0].text).toMatch(/^Confirmed/)
      expect(b.structuredContent).toMatchObject({ hash: second.hash, status: 'success' })
    }, 20_000)

    it('does not confirm a payment if an equal one took its place whose result was unknown until then', async () => {
      const { pay } = await wallet()
      const before = await publicClient.getBalance({ address: FRIEND })
      const real = globalThis.fetch
      vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init) => {
        const response = await real(url, init)
        if (JSON.parse(String(init?.body)).method === 'eth_sendRawTransaction') throw new TypeError('fetch failed')
        return response
      })
      const first = await pay()
      await node('anvil_dropAllTransactions')
      const requests = vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init) => {
        const { id, method } = JSON.parse(String(init?.body))
        return method === 'eth_getTransactionReceipt' ? Response.json({ jsonrpc: '2.0', id, error: { code: -32000, message: 'header not found' } }) : real(url, init)
      })
      await node('evm_mine')
      expect((await first.answer).structuredContent).toEqual({ hash: first.hash, status: 'unknown' })
      requests.mockRestore()
      const second = await pay()
      await node('anvil_dropAllTransactions')
      await node('eth_sendRawTransaction', [first.raw])
      await node('evm_mine')
      const { content, structuredContent } = await second.answer
      expect((await publicClient.getBalance({ address: FRIEND })) - before).toBe(5n)
      expect(content[0].text).toMatch(/^Not executed.* An equal transaction/)
      expect(structuredContent).toMatchObject({ hash: second.hash, status: 'replaced', replacedBy: first.hash })
    }, 20_000)

    /** Collects the payments that the node has answered from now on. None goes out before `atOnce` of them are signed. */
    function answeredPayments(atOnce = 1) {
      const real = globalThis.fetch
      const answered: Hex[] = []
      let signed = 0
      vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init) => {
        const { method, params } = JSON.parse(String(init?.body))
        if (method !== 'eth_sendRawTransaction') return real(url, init)
        signed++
        await expect.poll(() => signed, { timeout: 10_000 }).toBeGreaterThanOrEqual(atOnce)
        const response = await real(url, init)
        answered.push(params[0])
        return response
      })
      return answered
    }

    it.each<[string, (() => Promise<unknown>)?]>([
      ['sent at the same time'],
      ['sent again after the node lost the first', () => node('anvil_dropAllTransactions')],
    ])('confirms only one of two equal payments that are one and the same transaction: %s', async (_, lose) => {
      const { call } = await connect()
      const before = await publicClient.getBalance({ address: FRIEND })
      const answered = answeredPayments(lose ? 1 : 2)
      const pay = () => call('send_transaction', { chainId: 31337, to: FRIEND, value: '5' })
      const first = pay()
      if (lose) {
        await expect.poll(() => answered.length, { timeout: 10_000 }).toBe(1)
        await lose()
      }
      const second = pay()
      await expect.poll(() => answered.length, { timeout: 10_000 }).toBe(2)
      vi.restoreAllMocks()
      await node('evm_mine')
      const [a, b] = (await Promise.all([first, second])).sort((x, y) => x.structuredContent.status.localeCompare(y.structuredContent.status))
      expect((await publicClient.getBalance({ address: FRIEND })) - before).toBe(5n)
      const { hash, blockNumber } = b.structuredContent
      expect(b.structuredContent).toMatchObject({ hash: keccak256(answered[0]), status: 'success' })
      expect(a.structuredContent).toEqual({ hash, status: 'replaced', blockNumber, replacedBy: hash })
      expect(a.content[0].text).toMatch(new RegExp(`^Not executed a second time: ${hash}\\. .* in block ${blockNumber} `))
    }, 20_000)

    it('confirms only one of two equal payments that are one and the same transaction, if the owner raises its fee', async () => {
      const { call } = await connect()
      const nonce = await publicClient.getTransactionCount({ address: signer.address })
      const before = await publicClient.getBalance({ address: FRIEND })
      const real = globalThis.fetch
      const signed: Hex[] = []
      let looked = 0
      vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init) => {
        const { method, params } = JSON.parse(String(init?.body))
        if (method === 'eth_sendRawTransaction') { // neither goes out before both are signed, so they get the same nonce
          signed.push(params[0])
          await expect.poll(() => signed.length, { timeout: 10_000 }).toBeGreaterThan(1)
        }
        if (method === 'eth_blockNumber') await new Promise((r) => setTimeout(r, 500)) // so both hear of a new block at once
        if (method === 'eth_getBlockByNumber' && params[1]) looked++
        return real(url, init)
      })
      const requests = [1, 2].map(() => call('send_transaction', { chainId: 31337, to: FRIEND, value: '5' }))
      // The server looks through a block for another payment only once it has seen this one waiting to be mined.
      await expect.poll(() => looked, { timeout: 10_000 }).toBeGreaterThan(0)
      expect(signed[0]).toBe(signed[1])
      const fee = (await publicClient.estimateFeesPerGas()).maxFeePerGas * 10n
      const other = await createWalletClient({ account: signer, chain, transport: http() }).sendTransaction({ to: FRIEND, value: 5n, nonce, maxFeePerGas: fee, maxPriorityFeePerGas: fee })
      await node('evm_mine')
      const [a, b] = (await Promise.all(requests)).sort((x, y) => x.structuredContent.status.localeCompare(y.structuredContent.status))
      expect((await publicClient.getBalance({ address: FRIEND })) - before).toBe(5n)
      const hash = keccak256(signed[0])
      expect(a.structuredContent).toMatchObject({ hash, status: 'replaced', replacedBy: other })
      expect(b.structuredContent).toMatchObject({ hash: other, status: 'success', replaces: hash })
    }, 20_000)

    // The agent never heard of the first payment. If it hears that the second one was not executed, it pays again.
    it('confirms the second of two equal payments that are one and the same transaction, if the client gave up on the first', async () => {
      const { call } = await connect()
      const before = await publicClient.getBalance({ address: FRIEND })
      const answered = answeredPayments()
      const payment = { chainId: 31337, to: FRIEND, value: '5' }
      const stop = new AbortController()
      const first = call('send_transaction', payment, { signal: stop.signal })
      await expect.poll(() => answered.length, { timeout: 10_000 }).toBe(1)
      stop.abort('a person pressed stop')
      await expect(first).rejects.toThrow('pressed stop')
      await node('anvil_dropAllTransactions')
      const second = call('send_transaction', payment)
      await expect.poll(() => answered.length, { timeout: 10_000 }).toBe(2)
      vi.restoreAllMocks()
      await node('evm_mine')
      const { content, structuredContent } = await second
      expect((await publicClient.getBalance({ address: FRIEND })) - before).toBe(5n)
      expect(content[0].text).toMatch(/^Confirmed/)
      expect(structuredContent).toMatchObject({ hash: keccak256(answered[0]), status: 'success' })
    }, 20_000)

    it.each<[string, boolean, (() => unknown)?]>([
      ['the client gave up on that one', false],
      ['the client gave up on that one, and its block is older than the second request', false, clockAhead],
      ['the node had turned that one down', true],
    ])('confirms the second of two equal payments if the first took its place although %s', async (_, turnedDown, later = () => {}) => {
      const { call, pay } = await wallet()
      const before = await publicClient.getBalance({ address: FRIEND })
      const real = globalThis.fetch
      let raw: Hex | undefined
      vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init) => {
        const { id, method, params } = JSON.parse(String(init?.body))
        const response = await real(url, init)
        if (method !== 'eth_sendRawTransaction') return response
        raw = params[0]
        return turnedDown ? Response.json({ jsonrpc: '2.0', id, error: { code: -32000, message: 'txpool is full' } }) : response
      })
      const stop = new AbortController()
      const first = call('send_transaction', { chainId: 31337, to: FRIEND, value: '5' }, { signal: stop.signal })
      await expect.poll(() => raw, { timeout: 10_000 }).toBeDefined()
      if (turnedDown) expect((await first).isError).toBe(true)
      else {
        stop.abort('a person pressed stop')
        await expect(first).rejects.toThrow('pressed stop')
      }
      vi.restoreAllMocks()
      await node('anvil_dropAllTransactions') // the node that is asked next has not heard of it
      await node('evm_mine') // and the fee changes
      later()
      const second = await pay()
      await node('anvil_dropAllTransactions')
      await node('eth_sendRawTransaction', [raw])
      await node('evm_mine')
      const { content, structuredContent } = await second.answer
      expect((await publicClient.getBalance({ address: FRIEND })) - before).toBe(5n)
      expect(content[0].text).toMatch(/^Confirmed/)
      expect(structuredContent).toMatchObject({ hash: keccak256(raw!), status: 'success', replaces: second.hash })
    }, 20_000)
  })

  describe('when the node does not say what became of a payment', () => {
    type Request = { id: number; method: string; params: any[] }
    /**
     * Stands between the server and the node. `ask` passes the request on, `hang` never answers it, and `sent` tells whether
     * a payment was handed over before.
     */
    type Between = (request: Request, ask: () => Promise<Response>, sent: boolean, hang: () => Promise<Response>) => Response | Promise<Response>
    const balance = () => publicClient.getBalance({ address: FRIEND })
    const sending = (r: Request) => r.method === 'eth_sendRawTransaction'
    const gives = (result: unknown) => ({ id }: Request) => Response.json({ jsonrpc: '2.0', id, result })
    const says = (code: number, message: string) => ({ id }: Request) => Response.json({ jsonrpc: '2.0', id, error: { code, message } })
    const lost = () => { throw new TypeError('fetch failed') }
    /** A payment that a person approves after so many seconds. */
    const approvedAfter = (seconds: number) => ({ value: parseEther('0.8').toString(), approvals: async () => { await vi.advanceTimersByTimeAsync(seconds * 1000); return { approved: true } } })
    afterEach(() => {
      vi.useRealTimers()
      vi.restoreAllMocks()
    })

    /** Pays. So many `seconds` pass as soon as the server only waits for the node. After a minute, a client gives up by default. */
    async function pay(between: Between, { seconds, value = '5', timeout, ...opts }: Partial<McpOptions> & { seconds?: number; value?: string; timeout?: number } = {}) {
      const { call } = await connect(opts)
      const before = await balance()
      const real = globalThis.fetch
      let hash: Hex | undefined
      const answers: Promise<unknown>[] = []
      let waits = () => {}
      const waiting = new Promise<void>((resolve) => { waits = resolve })
      const spy = vi.spyOn(globalThis, 'fetch').mockImplementation((url, init) => {
        const request = JSON.parse(String(init?.body)) as Request
        const sent = hash !== undefined
        if (sending(request)) hash = keccak256(request.params[0])
        let asked = false
        const ask = () => {
          asked = true
          const response = real(url, init)
          answers.push(response.then((r) => r.clone().text()).catch(() => {}))
          return response
        }
        const answer = between(request, ask, sent, () => new Promise((_, reject) => { init!.signal!.addEventListener('abort', () => reject(init!.signal!.reason)) }))
        if (hash && (!asked || request.method === 'eth_blockNumber')) waits()
        return Promise.resolve(answer)
      })
      if (seconds !== undefined) vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'Date'], shouldAdvanceTime: true })
      const answer = call('send_transaction', { chainId: 31337, to: FRIEND, value }, timeout ? { timeout } : undefined)
      if (seconds) {
        await Promise.race([answer, waiting])
        const pass = async () => {
          for (let i = 0; i < seconds; i++) {
            await Promise.all(answers) // on a slow computer, the time would run ahead of them
            await vi.advanceTimersByTimeAsync(1_000)
          }
        }
        await Promise.all([answer, pass()])
      }
      const { isError, content, structuredContent } = await answer
      vi.useRealTimers()
      spy.mockRestore()
      return { isError, text: content[0].text, result: structuredContent, hash: hash!, paid: (await balance()) - before }
    }

    it('gives the agent the hash before its client gives up, if the node stops answering', async () => {
      const { isError, text, result, hash, paid } = await pay((_r, ask, sent, hang) => (sent ? hang() : ask()), { seconds: 60 })
      expect(paid).toBe(5n)
      expect(isError).toBeFalsy()
      expect(text).toMatch(/^Sent, but the result is not known yet/)
      expect(text).toContain(hash)
      expect(text).toContain('do not send it again')
      expect(result).toEqual({ hash, status: 'unknown' })
    }, 20_000)

    it.each<[string, RegExp, Between]>([
      ['nobody mines the payment', /^Sent, but the result is not known yet/, (_r, ask) => ask()],
      ['the node has the payment already', /^May have been sent.*already known/, async (r, ask) => { const taken = await ask(); return sending(r) ? says(-32000, 'already known')(r) : taken }],
    ])('does so too if %s, and it can still go through later', async (_, start, between) => {
      const node = (method: string, params: unknown[] = []) => publicClient.request({ method, params } as any)
      await node('evm_setAutomine', [false])
      try {
        const { isError, text, result, hash, paid } = await pay(between, { seconds: 60 })
        expect(paid).toBe(0n)
        expect(isError).toBeFalsy()
        expect(text).toMatch(start)
        expect(result).toEqual({ hash, status: 'unknown' })
        await node('evm_mine')
        expect((await publicClient.getTransactionReceipt({ hash })).status).toBe('success')
      } finally {
        await node('evm_setAutomine', [true])
      }
    }, 20_000)

    it.each<[string, string, Between, ReturnType<typeof approvedAfter>?]>([
      ['the connection breaks', 'fetch failed', (r, ask) => (sending(r) ? lost() : ask())],
      ['the node hangs', 'timed out', (r, ask, _sent, hang) => (sending(r) ? hang() : ask())],
      ['the node hangs, and it took a person 59 s to approve the payment', '', (r, ask, _sent, hang) => (sending(r) ? hang() : ask()), approvedAfter(59)],
      ['its nonce is used and then the node hangs', 'nonce too low', (r, ask, sent, hang) => (sending(r) ? says(-32000, 'nonce too low')(r) : sent ? hang() : ask())],
    ])('says so if it cannot tell whether the node took the payment: %s', async (_, reason, between, opts) => {
      const { isError, text, result, hash, paid } = await pay(between, { seconds: 60, ...opts })
      expect(paid).toBe(0n)
      expect(isError).toBeFalsy()
      expect(text).toMatch(/^May have been sent/)
      expect(text).toContain(reason)
      expect(text).toContain(hash)
      expect(text).toContain('do not send it again')
      expect(result).toEqual({ hash, status: 'unknown' })
    }, 20_000)

    /** A node that takes a second to answer. */
    const slowly = (between: Between): Between => async (r, ...rest) => { if (sending(r)) await vi.advanceTimersByTimeAsync(1_000); return between(r, ...rest) }

    it.each([
      ['56 s, and most clients give up after 60 s', 56, undefined],
      ['3 minutes, and the client has more patience than most', 180, 600_000],
    ])('still says what became of a payment if it took a person %s', async (_, seconds, timeout) => {
      const good = await pay(slowly((_r, ask) => ask()), { seconds: 0, timeout, ...approvedAfter(seconds) })
      expect(good.paid).toBe(parseEther('0.8'))
      expect(good.text).toMatch(/^Confirmed in block/)
      const bad = await pay(slowly((r, ask) => (sending(r) ? says(-32000, 'insufficient funds for gas * price + value')(r) : ask())), { seconds: 0, timeout, ...approvedAfter(seconds) })
      expect(bad.isError).toBe(true)
      expect(bad.text).toContain('insufficient funds')
    }, 20_000)

    it('does not make a client wait that has only a little more patience than most', async () => {
      const { text, result, hash, paid } = await pay((_r, ask, sent, hang) => (sent ? hang() : ask()), { seconds: 80, timeout: 80_000, ...approvedAfter(61) })
      expect(paid).toBe(parseEther('0.8'))
      expect(text).toMatch(/^Sent, but the result is not known yet/)
      expect(result).toEqual({ hash, status: 'unknown' })
    }, 20_000)

    it('waits for a payment that is mined after 30 s, and stops asking for it once it has answered', async () => {
      const wait = (seconds: number) => {
        let sentAt = 0, last = 0
        const between: Between = (r, ask, sent) => {
          last = Date.now()
          if (sending(r)) sentAt = last
          const passed = (last - sentAt) / 1000
          return !sent || passed > seconds ? ask() : gives(r.method === 'eth_blockNumber' ? toHex(1000 + Math.floor(passed)) : null)(r)
        }
        return { between, asked: () => (last - sentAt) / 1000 }
      }
      const mined = await pay(wait(30).between, { seconds: 60 })
      expect(mined.paid).toBe(5n)
      expect(mined.text).toMatch(/^Confirmed in block/)
      const { between, asked } = wait(Infinity)
      expect((await pay(between, { seconds: 120 })).result.status).toBe('unknown')
      expect(asked()).toBeLessThan(90) // viem finishes the look-up that it has begun
    }, 20_000)

    it('does not call a payment failed because the node cannot find out about it', async () => {
      const { isError, text, result, hash, paid } = await pay((r, ask, sent) => (sent && r.method === 'eth_getTransactionReceipt' ? says(-32000, 'header not found')(r) : ask()))
      expect(paid).toBe(5n)
      expect(isError).toBeFalsy()
      expect(text).toMatch(/^Sent, but the result is not known yet.*header not found/)
      expect(result).toEqual({ hash, status: 'unknown' })
    })

    it.each<[string, (r: Request) => Response, number?]>([
      ['the connection breaks', lost],
      ['a gateway fails', () => new Response('Bad Gateway', { status: 502 })],
      ['a gateway runs out of time', () => new Response('Request Timeout', { status: 408 })],
      ['a gateway has an internal error', says(-32603, 'Internal error')],
      ['the node says "already known"', says(-32000, 'already known')],
      ['the node says "known transaction"', says(-32003, 'known transaction')],
      ['the node says "nonce too low"', says(-32000, 'nonce too low')], // because the payment is mined
      ['the node says "nonce too low" and the next one is behind', says(-32000, 'nonce too low'), 2],
    ])('finds the payment on chain if %s after the node took it', async (_, answer, behind = 0) => {
      const { isError, text, result, hash, paid } = await pay(async (r, ask, sent) => {
        const taken = await ask()
        return sending(r) ? answer(r) : sent && r.method === 'eth_getTransactionReceipt' && behind-- > 0 ? gives(null)(r) : taken
      })
      expect(paid).toBe(5n)
      expect(isError).toBeFalsy()
      expect(text).toMatch(/^Confirmed in block/)
      expect(result).toMatchObject({ hash, status: 'success' })
    })

    it('says so too if it was told not to wait for the receipt', async () => {
      const sent = await pay((_r, ask) => ask(), { waitForReceipt: false })
      expect(sent).toMatchObject({ text: `Sent: ${sent.hash}`, result: { hash: sent.hash } })
      const unclear = await pay((r, ask) => (sending(r) ? new Response('', { status: 502 }) : ask()), { waitForReceipt: false })
      expect(unclear.text).toMatch(/^May have been sent.* Reason: HTTP request failed/)
      expect(unclear.result).toEqual({ hash: unclear.hash, status: 'unknown' })
    })

    it.each<[string, (r: Request) => Response]>([
      ['nonce', says(-32000, 'nonce too low')], // because another transaction used it
      ...['insufficient funds for gas * price + value', 'replacement transaction underpriced', 'exceeds block gas limit', 'oversized data: transaction size 131073, limit 131072',
        'transaction type not supported', 'future transaction tries to replace pending', 'txpool is full', 'rate limit reached', 'Too Many Requests'].map((message): [string, (r: Request) => Response] => [message, says(-32000, message)]),
      ...[-32601, -32602, -32003, -32004, -32005, -32007, 429].map((code): [string, (r: Request) => Response] => [`no, because of ${code}`, says(code, `no, because of ${code}`)]),
      ['429', () => new Response('slow down', { status: 429 })],
      ['slow down', (r) => new Response(says(-32000, 'slow down')(r).body, { status: 429 })],
      ['403', () => new Response('Forbidden', { status: 403 })],
    ])('still reports a payment as failed if the node turns it down: %s', async (reason, answer) => {
      const { isError, text, paid } = await pay((r, ask, sent) => (sending(r) ? answer(r) : sent ? gives(null)(r) : ask()), { seconds: 60 })
      expect(paid).toBe(0n)
      expect(isError).toBe(true)
      expect(text).toContain(reason)
      expect(text).not.toContain('do not send it again')
    }, 20_000)

    it('does not pay if the approval comes after the client gave up', async () => {
      const audit = new MemoryAuditLog()
      const before = await balance()
      let approve = (_: Answer) => {}
      const { call } = await connect({ audit, elicit: () => new Promise((resolve) => { approve = resolve }) })
      await expect(call('send_transaction', { chainId: 31337, to: FRIEND, value: parseEther('0.8').toString() }, { timeout: 500 })).rejects.toThrow('Request timed out')
      approve({ action: 'accept', content: { approve: true } })
      await expect.poll(() => audit.entries.length).toBe(1)
      expect(audit.entries[0]).toMatchObject({ outcome: 'error', approval: { approved: true } })
      expect(audit.entries[0].error).toContain('stopped waiting')
      expect((await call('wallet_info')).structuredContent.usage[0].left).toBe('5 eth')
      expect(await balance()).toBe(before)
    })

    it('does not pay if the client gives up while the signer is at work', async () => {
      const audit = new MemoryAuditLog()
      let finish = () => {}
      const slow = { ...signer, signTransaction: (tx: any) => new Promise<Hex>((resolve) => { finish = () => resolve(signer.signTransaction(tx)) }) } as typeof signer
      const { call } = await connect({ audit, signer: slow })
      await expect(call('send_transaction', { chainId: 31337, to: FRIEND, value: '5' }, { timeout: 500 })).rejects.toThrow('Request timed out')
      const requests = vi.spyOn(globalThis, 'fetch')
      finish()
      await expect.poll(() => audit.entries.map((e) => e.outcome)).toEqual(['error'])
      expect(audit.entries[0].error).toContain('stopped waiting')
      expect(requests).not.toHaveBeenCalled()
      requests.mockRestore()
      expect((await call('wallet_info')).structuredContent.usage[0].left).toBe('5 eth')
    })

    it('does not count a payment if the client gives up while the audit log is locked', async () => {
      const path = join(await mkdtemp(join(tmpdir(), 'txfence-locked-')), 'audit.jsonl'), audit = new FileAuditLog(path)
      await mkdir(`${path}.lock`)
      await writeFile(join(`${path}.lock`, '1-0123456789abcdef-x'), '') // of a server in another container
      const append = vi.spyOn(audit, 'append')
      const { call } = await connect({ audit })
      await expect(call('send_transaction', { chainId: 31337, to: FRIEND, value: '5' }, { timeout: 500 })).rejects.toThrow('Request timed out')
      expect(append).toHaveBeenCalledOnce()
      await rm(`${path}.lock`, { recursive: true })
      await expect.poll(async () => (await audit.read()).map((e) => [e.outcome, e.error])).toEqual([['error', expect.stringContaining('stopped waiting')]])
      expect((await call('wallet_info')).structuredContent.usage[0].left).toBe('5 eth')
    })

    it('does not pay if the client gives up while the payment is written to the audit log', async () => {
      let written = () => {}
      const append = vi.fn(() => new Promise<void>((resolve) => { written = resolve }))
      const { call } = await connect({ audit: { append } as any })
      const stop = new AbortController()
      const answer = call('send_transaction', { chainId: 31337, to: FRIEND, value: '5' }, { signal: stop.signal })
      await expect.poll(() => append.mock.calls.length, { timeout: 10_000 }).toBe(1)
      stop.abort('a person pressed stop')
      await expect(answer).rejects.toThrow('pressed stop')
      const requests = vi.spyOn(globalThis, 'fetch')
      await call('check_transaction', { chainId: 31337, to: FRIEND, value: '5' }) // the server has heard of it by then
      written()
      await call('check_transaction', { chainId: 31337, to: FRIEND, value: '5' })
      expect(requests).not.toHaveBeenCalled()
    })
  })

  describe('when something fails and the RPC URL has an API key', () => {
    const API_KEY = 'k3yAbCdEf0123456789', TOKEN = 't0k3n-9f8e7d6c5b4a', PASSWORD = 'open sesame'
    const SECRET_URL = `https://node.example/v2/${API_KEY}?apikey=${TOKEN}`
    const token = '0x3333333333333333333333333333333333333333'
    const payment = { chainId: 31337, to: FRIEND, value: '5' }
    const tools = {
      wallet_info: {},
      check_transaction: payment,
      send_transaction: payment,
      sign_typed_data: { domain: { chainId: 31337, verifyingContract: token }, types: { Note: [{ name: 'text', type: 'string' }] }, primaryType: 'Note', message: { text: 'gm' } },
      sign_message: { message: 'gm' },
    }
    const open = { ...policy, assets: [...policy.assets, { id: 'usd', chain: 'eip155:31337', address: token }], messages: { personal: 'allow' as const, typedDataDomains: [{ chain: 'eip155:31337', verifyingContract: token }] } }
    /** A key that is kept by a service, which is asked for signatures at the same URL, with another copy of viem. */
    const service = createWalletClient({ transport: http(SECRET_URL) })
    const asks = (method: string) => (request: unknown) =>
      service.request({ method, params: [request, PASSWORD] } as any).catch((error) => { throw Object.assign(new Error(error.message), error) })
    const remote = { ...signer, signTransaction: asks('eth_signTransaction'), signTypedData: asks('eth_signTypedData_v4'), signMessage: asks('personal_sign') } as typeof signer

    /** Answers a request in place of the node. Without an answer, the node gets the request. */
    type Fault = (request: { id: number; method: string; params: any[] }, body: string) => Response | undefined
    const answers = (status: number, text: string): Fault => (_r, body) => new Response(text.replace('<request>', body), { status, headers: { 'retry-after': '0' } })
    const says = (code: number, message: string): Fault => ({ id, params = [] }) => Response.json({ jsonrpc: '2.0', id, error: { code, message: message.replace('<transaction>', params[0]) } })
    const lost: Fault = () => { throw new TypeError('fetch failed') }
    afterEach(() => { vi.restoreAllMocks() })

    /** Calls tools, and makes sure that neither the agent nor the audit log gets to see what is only for the owner. */
    async function use(names: string[], fault: Fault, opts: Partial<McpOptions> = {}, args = {}) {
      const audit = new MemoryAuditLog()
      const secrets = ['node.example', API_KEY, TOKEN, PASSWORD, 'Request body', 'params']
      vi.restoreAllMocks() // of an earlier call
      const real = globalThis.fetch
      vi.spyOn(globalThis, 'fetch').mockImplementation(async (_url, init) => {
        const body = String(init?.body), request = JSON.parse(body)
        if (request.method === 'eth_sendRawTransaction') secrets.push(request.params[0].slice(2))
        return fault(request, body) ?? real(RPC, init)
      })
      const { call } = await connect({ rpc: { 31337: SECRET_URL }, policy: open, simulate: true, audit, ...opts })
      const results = await Promise.all(names.map((name) => call(name, { ...tools[name as keyof typeof tools], ...args })))
      const seen = JSON.stringify([results, audit.entries], (_k, v) => (typeof v === 'bigint' ? v.toString() : v))
      expect(secrets.filter((secret) => seen.includes(secret))).toEqual([])
      return { results, texts: results.map((r) => r.content[0].text), audit: audit.entries }
    }

    it.each<[string, Fault, string]>([
      ['cannot be reached', lost, 'fetch failed'],
      ['is asked too often', answers(429, 'slow down'), '"slow down" (HTTP 429)'],
      ['repeats the path', answers(404, `Cannot POST /v2/${API_KEY}?apikey=${TOKEN}`), '"Cannot POST [hidden]" (HTTP 404)'],
      ['repeats the URL', says(-32603, `upstream ${SECRET_URL} failed`), 'upstream [hidden] failed'],
    ])('no tool gives away the URL if the node or the signer %s', async (_, fault, reason) => {
      const { results: [info, check, ...rest], texts, audit } = await use(Object.keys(tools), fault, { signer: remote })
      expect(info.structuredContent.balances).toEqual({ eth: `unavailable: ${reason}`, usd: `unavailable: ${reason}` })
      expect(check.structuredContent.findings[0].message).toBe(`simulation failed: ${reason}`)
      expect(rest.map((r) => r.isError)).toEqual([true, true, true])
      expect(texts.slice(2)).toEqual([`Nothing was sent: ${reason}`, reason, reason])
      expect(audit.map((entry) => entry.error)).toEqual([reason, reason])
    }, 20_000)

    it.each([
      ['there is no contract', { result: '0x' }, 'returned no data ("0x"). This could be due to any of the following: '],
      ['the contract refuses', { error: { code: 3, message: 'execution reverted', data: '0xab12cd34' } }, 'reverted with the following signature: 0xab12cd34'],
    ])('wallet_info says why it has no balance if %s', async (_, answer, why) => {
      const { results: [info] } = await use(['wallet_info'], ({ id, method }) => (method === 'eth_call' ? Response.json({ jsonrpc: '2.0', id, ...answer }) : undefined))
      expect(info.structuredContent.balances.usd).toContain(`unavailable: The contract function "balanceOf" ${why}`)
    })

    it('no tool repeats what the signer was asked', async () => {
      const { texts } = await use(['send_transaction', 'sign_typed_data', 'sign_message'], (r, body) => (/sign/i.test(r.method) ? answers(400, 'cannot read <request>')(r, body) : undefined), { signer: remote })
      for (const text of texts) expect(text).toMatch(/"cannot read .*sign.*\[hidden\]" \(HTTP 400\)$/i)
    })

    it('no tool gives away the URL if the result of a simulation has it', async () => {
      const error = { code: -32015, message: `cannot read the state from ${SECRET_URL}` }
      const { texts } = await use(['check_transaction', 'send_transaction'], ({ id, method }) => (method === 'eth_simulateV1' ? Response.json({ jsonrpc: '2.0', id, result: simulated({ status: '0x0', returnData: '0x', gasUsed: '0x0', logs: [], error }) }) : undefined))
      for (const text of texts) expect(text).toMatch(/\n- simulation reverted: cannot read the state from \[hidden\]$/)
    })

    it.each<[string, Fault, string | RegExp]>([
      ['with HTTP 429', answers(429, 'slow down'), '"slow down" (HTTP 429)'],
      ['with HTTP 403 and no reason', answers(403, ''), 'HTTP request failed. (HTTP 403)'],
      ['and repeats the request', answers(400, 'cannot read <request>'), /^"cannot read .*eth_sendRawTransaction.*\[hidden\]" \(HTTP 400\)$/],
      ['because it has no room', says(-32000, 'txpool is full'), 'txpool is full'],
      ['and repeats the transaction', says(-32003, 'rejected: <transaction>'), 'rejected: [hidden]'],
      ['because of the balance', says(-32000, 'insufficient funds for gas * price + value'), 'insufficient funds for gas * price + value'],
    ])('the agent does not get the signed transaction if the node turns it down %s', async (_, fault, reason) => {
      const { results: [sent], texts: [text] } = await use(['send_transaction'], (r, body) => (r.method === 'eth_sendRawTransaction' ? fault(r, body) : undefined))
      expect(sent.isError).toBe(true)
      expect(text).toEqual(typeof reason === 'string' ? reason : expect.stringMatching(reason))
    })

    it('the agent does not get it either if the result is unknown', async () => {
      const { results: [sent], texts: [text] } = await use(['send_transaction'], (r, body) => (r.method === 'eth_sendRawTransaction' ? answers(502, `${SECRET_URL} did not answer <request>`)(r, body) : undefined), { waitForReceipt: false })
      expect(sent.structuredContent.status).toBe('unknown')
      expect(text).toMatch(/^May have been sent.* Reason: "\[hidden\] did not answer .*\[hidden\]/)
    })

    it.each<[string, Fault, string]>([
      ['cannot be reached', lost, 'fetch failed'],
      ['is asked too often', answers(429, 'slow down'), '"slow down" (HTTP 429)'],
      ['repeats the path', answers(404, `Cannot POST /v2/${API_KEY}?apikey=${TOKEN}`), '"Cannot POST [hidden]" (HTTP 404)'],
      ['repeats the URL', says(-32603, `upstream ${SECRET_URL} failed`), 'upstream [hidden] failed'],
    ])('the agent does not get the URL when it looks up a payment and the node %s', async (_, fault, reason) => {
      const log = new MemoryAuditLog(), audit = Object.assign(log, { read: async () => log.entries })
      const { results: [{ structuredContent: { hash } }] } = await use(['send_transaction'], () => undefined, { audit, waitForReceipt: false })
      vi.restoreAllMocks()
      const { results: [found], texts: [text] } = await use(['transaction_status'], fault, { audit }, { hash })
      expect(found.isError).toBeFalsy()
      expect(found.structuredContent).toMatchObject({ hash, status: 'unknown' })
      expect(text).toContain(`Reason: ${reason}\n`)
    }, 20_000)

    it('the agent does not get the URL of an audit log that cannot be read', async () => {
      const read = async () => { throw new Error('no connection to postgres://me:pa55w0rd@log.example:5432') }
      const { texts: [text] } = await use(['transaction_status'], () => undefined, { audit: Object.assign(new MemoryAuditLog(), { read }) }, { hash: `0x${'ab'.repeat(32)}` })
      expect(text).toMatch(/^The audit log could not be read.* Reason: no connection to \[hidden\]$/)
    })

    it('does not give away the URL of a service that could not be asked for an approval', async () => {
      const bot = 'https://chat.example/bot123456:AAbCdEf/send'
      const { texts: [text], audit } = await use(['send_transaction'], () => undefined, { approvals: async () => { throw new Error(`request to ${bot} failed`) } }, { value: parseEther('0.8').toString() })
      expect(text).toMatch(/^Refused by the wallet policy.*\n- approver failed: request to \[hidden\] failed$/s)
      expect(audit[0].approval?.note).toBe('approver failed: request to [hidden] failed')
    })

    it('no tool gives away the URL of a budget store that fails', async () => {
      const fails = async () => { throw new Error('no connection to redis://:pa55w0rd@store.example:6379') }
      const { results, texts } = await use(Object.keys(tools), () => undefined, { store: { used: fails, reserve: fails, release: async () => {} } })
      expect(results.map((r) => r.isError)).toEqual([true, true, true, true, true])
      const why = 'no connection to [hidden]'
      expect(texts).toEqual([why, why, `Nothing was sent: ${why}`, why, why])
    })

    it('does not give away the API key if the signer or the approver asks the same node and reports its answer', async () => {
      const asksNode = async () => { throw new Error(`cannot check the last payment: limit for ${API_KEY} reached`) }
      const why = 'cannot check the last payment: limit for [hidden] reached'
      const { texts, audit } = await use(['send_transaction', 'sign_message'], () => undefined, { signer: { ...signer, signTransaction: asksNode, signMessage: asksNode } as typeof signer })
      expect(texts).toEqual([`Nothing was sent: ${why}`, why])
      expect(audit.map((entry) => entry.error)).toEqual([why, why])
      const { texts: [text] } = await use(['send_transaction'], () => undefined, { approvals: asksNode }, { value: parseEther('0.8').toString() })
      expect(text).toContain(`\n- approver failed: ${why}`)
    })

    it('still lets a signer send the person to a page', async () => {
      const page = { mode: 'url' as const, message: 'Log in to sign', url: 'https://keys.example/login', elicitationId: '1' }
      const sign = async (error: Error) => {
        const { call } = await connect({ policy: open, signer: { ...signer, signMessage: async () => { throw error } } as typeof signer })
        return call('sign_message', tools.sign_message)
      }
      await expect(sign(new UrlElicitationRequiredError([page]))).rejects.toMatchObject({ elicitations: [page] })
      await expect(sign(new McpError(ErrorCode.UrlElicitationRequired, 'log in first', { elicitations: [page] }))).rejects.toMatchObject({ elicitations: [page] })
      const other: any = await sign(new McpError(ErrorCode.RequestTimeout, `no answer from https://keys.example/${API_KEY}`))
      expect(other.content[0].text).toBe('MCP error -32001: no answer from [hidden]')
    })

    it('leaves its own errors as they are', async () => {
      const { texts: [text] } = await use(['send_transaction'], () => undefined, {}, { chainId: 1 })
      expect(text).toBe('no RPC configured for chain 1; configured: 31337')
    })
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

    for (const [answer, note] of [[{ action: 'accept', content: { approve: false } }, 'human refused'], [{ action: 'decline' }, 'human declined'], [{ action: 'cancel' }, 'human canceled']] as const) {
      const { call } = await connect({ elicit: () => answer })
      const unsigned = await call('send_transaction', { chainId: 31337, to: FRIEND, value: parseEther('0.8').toString() })
      expect(unsigned.isError).toBe(true)
      expect(unsigned.content[0].text.split('\n').at(-1)).toBe(`- ${note}`)
    }
  })

  describe('native coin that goes along with a call', () => {
    const TOKEN = '0x3333333333333333333333333333333333333333' as Address
    const abi = parseAbi(['function transfer(address,uint256)', 'function transferFrom(address,address,uint256)', 'function approve(address,uint256)', 'function increaseAllowance(address,uint256)', 'function setApprovalForAll(address,bool)', 'function pay()'])
    const [friend, self] = [FRIEND, signer.address].map((a) => a.toLowerCase())
    const okb = { id: 'okb', chain: 'eip155:196', decimals: 18 } // the native coin of another chain
    const usd = { id: 'usd', chain: 'eip155:31337', address: TOKEN, decimals: 2 }
    // A person is asked about everything after the first payment. The reason then says nothing about native coin.
    const oneWithoutAsking = {
      ...policy,
      chains: ['eip155:196', ...policy.chains],
      assets: [okb, ...policy.assets, usd],
      recipients: [...policy.recipients, { address: signer.address }], // to pull tokens in
      contracts: [{ chain: 'eip155:31337', address: TOKEN, functions: ['pay()'], allowValue: true }],
      rateLimits: [{ seconds: 3600, maxTx: 1 }],
      onViolation: { overLimit: 'ask' as const },
    }

    it.each([
      [`Send 500 usd of token ${TOKEN} to ${friend}`, encodeFunctionData({ abi, functionName: 'transfer', args: [FRIEND, 50_000n] }), `, and send 0.05 eth to ${TOKEN}`],
      [`Send 500 usd of token ${TOKEN} to ${self} from ${STRANGER}`, encodeFunctionData({ abi, functionName: 'transferFrom', args: [STRANGER, signer.address, 50_000n] }), `, and send 0.05 eth to ${TOKEN}`],
      [`Let ${friend} spend up to 500 usd of token ${TOKEN} (approve)`, encodeFunctionData({ abi, functionName: 'approve', args: [FRIEND, 50_000n] }), `, and send 0.05 eth to ${TOKEN}`],
      [`Let ${friend} spend up to 500 usd of token ${TOKEN} (increaseAllowance)`, encodeFunctionData({ abi, functionName: 'increaseAllowance', args: [FRIEND, 50_000n] }), `, and send 0.05 eth to ${TOKEN}`],
      [`Let ${friend} move every NFT of ${TOKEN}`, encodeFunctionData({ abi, functionName: 'setApprovalForAll', args: [FRIEND, true] }), `, and send 0.05 eth to ${TOKEN}`],
      [`Stop letting ${friend} move every NFT of ${TOKEN}`, encodeFunctionData({ abi, functionName: 'setApprovalForAll', args: [FRIEND, false] }), `, and send 0.05 eth to ${TOKEN}`],
      [`Call 0x1b9265b8 on ${TOKEN}`, encodeFunctionData({ abi, functionName: 'pay' }), ' with 0.05 eth'],
    ])('is shown to the person who approves, and by check_transaction: %s', async (text, data, along) => {
      const { call, prompts } = await connect({ policy: oneWithoutAsking, elicit: () => ({ action: 'decline' }) })
      expect((await call('send_transaction', { chainId: 31337, to: FRIEND, value: '1' })).isError).toBeFalsy()
      const why = '- more than 1 transactions in 3600s'
      for (const [value, shown] of [['0', text], [parseEther('0.05').toString(), text + along]]) {
        const request = { chainId: 31337, to: TOKEN, value, data }
        await call('send_transaction', request)
        expect(prompts.pop()).toBe(`An agent wants this wallet to sign:\n• ${shown}\n\nThe policy asks for your approval because:\n${why}`)
        expect((await call('check_transaction', request)).content[0].text).toBe(`Needs human approval: ${shown}\n${why}`)
      }
    })

    it('is in the description of a deployment, which the policy never lets anyone approve', () => {
      const eth = { id: 'eth', chain: 'eip155:31337', decimals: 18, windows: [] }
      expect(describeIntent({ kind: 'contract-creation', chain: 'eip155:31337', value: parseEther('0.05') }, [eth])).toBe('Deploy a new contract with 0.05 eth')
      expect(describeIntent({ kind: 'contract-creation', chain: 'eip155:31337', value: 0n }, [eth])).toBe('Deploy a new contract')
    })

    it('is described in the same way for an intent from the audit log, where amounts are text', () => {
      const assets = [{ ...okb, windows: [] }, { ...usd, windows: [] }, { id: 'eth', chain: 'eip155:31337', decimals: 18, windows: [] }]
      const logged = (value: string) => describeIntent(JSON.parse(JSON.stringify({ kind: 'token-transfer', chain: 'eip155:31337', token: TOKEN, to: friend, amount: '50000', value })), assets)
      expect(logged('0')).toBe(`Send 500 usd of token ${TOKEN} to ${friend}`)
      expect(logged(parseEther('0.05').toString())).toBe(`Send 500 usd of token ${TOKEN} to ${friend}, and send 0.05 eth to ${TOKEN}`)
    })
  })

  describe('what a simulation sees leaving the wallet', () => {
    const USD = '0x7777777777777777777777777777777777777777' as Address // in the policy, with decimals
    const PTS = '0x8888888888888888888888888888888888888888' as Address // in the policy, without decimals
    const JUNK = '0x9999999999999999999999999999999999999999' as Address // not in the policy
    const NFT = '0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' as Address // not in the policy
    const GIFT = '0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' as Address // gives tokens to the wallet
    const SHOP = '0x5555555555555555555555555555555555555555' as Address // takes 200 usd
    const MIXED = '0x5555555555555555555555555555555555555556' as Address // takes a bit of everything, gives some back
    const FAUCET = '0x5555555555555555555555555555555555555557' as Address // only gives
    const selector = (signature: string) => keccak256(toHex(signature)).slice(0, 10) as Hex
    const pay = selector('pay()')
    const UNSEEN = 'The simulation reads only standard token events (ERC-20, ERC-721, ERC-1155, Permit2). It does not show a token that leaves without reporting it, like a wrapped coin when it is unwrapped, nor other rights this transaction may give, such as owning a contract. On the chain, a contract can also do something else than in a simulation.'

    // Contracts of a few bytes, put on the node as they are. The simulation reads the events that they report.
    const TRANSFER = 'ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef'
    const word = (n: bigint) => toHex(n, { size: 32 }).slice(2)
    /** A token that, however it is called, reports `amount` going from the wallet that signed (tx.origin) to its caller, or the other way. */
    const token = (amount: bigint, way: 'out' | 'in' = 'out') => `0x7f${word(amount)}600052${way === 'out' ? '3332' : '3233'}7f${TRANSFER}60206000a300` as Hex
    /** An NFT contract that reports NFT `id` going from the wallet to its caller. */
    const nft = (id: bigint) => `0x7f${word(id)}33327f${TRANSFER}60006000a400` as Hex
    /** A contract that calls each of these in turn. It keeps the native coin that comes with the call. */
    const calls = (...contracts: Address[]) => `0x${contracts.map((c) => `6000600060006000600073${c.slice(2)}5af150`).join('')}00` as Hex
    beforeAll(async () => {
      const code: [Address, Hex][] = [
        [USD, token(20_000n)], [PTS, token(1_500n)], [JUNK, token(30_000n)], [NFT, nft(7n)], [GIFT, token(50_000n, 'in')],
        [SHOP, calls(USD)], [MIXED, calls(JUNK, GIFT, NFT, PTS, USD)], [FAUCET, calls(GIFT)],
      ]
      for (const [address, bytes] of code) await publicClient.request({ method: 'anvil_setCode', params: [address, bytes] } as any)
    })
    afterEach(() => { vi.restoreAllMocks() })
    /** The node answers eth_simulateV1 with this, and everything else as usual. */
    function simulationAnswers(answer: Record<string, unknown>) {
      const real = globalThis.fetch
      vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init) => {
        const { id, method } = JSON.parse(String(init?.body))
        return method === 'eth_simulateV1' ? Response.json({ jsonrpc: '2.0', id, ...answer }) : real(url, init)
      })
    }

    const shopping = {
      ...policy,
      assets: [...policy.assets, { id: 'usd', chain: 'eip155:31337', address: USD, decimals: 2 }, { id: 'pts', chain: 'eip155:31337', address: PTS }],
      contracts: [SHOP, MIXED, FAUCET].map((address) => ({ chain: 'eip155:31337', address, functions: ['pay()'], allowValue: true })),
      onViolation: { unknownAsset: 'ask' as const, unknownContract: 'ask' as const },
      simulation: { onRevert: 'ask' as const, onUnavailable: 'ask' as const },
    }
    /** The form that a person gets for this payment. They decline it. */
    async function form(to: Address, value: string, opts: Partial<McpOptions> = {}, data = pay) {
      const { call, prompts } = await connect({ policy: shopping, simulate: true, elicit: () => ({ action: 'decline' }), ...opts })
      expect((await call('send_transaction', { chainId: 31337, to, value, data })).isError).toBe(true)
      expect(prompts).toHaveLength(1)
      return prompts[0]
    }

    it('is on the form, also what the calldata does not say', async () => {
      const value = parseEther('0.6').toString()
      expect(await form(SHOP, value)).toBe([
        'An agent wants this wallet to sign:',
        `• Call ${pay} on ${SHOP} with 0.6 eth`,
        '',
        'In a simulation, this leaves the wallet:',
        '• 0.6 eth',
        '• 200 usd',
        UNSEEN,
        '',
        'The policy asks for your approval because:',
        '- Native value of 0.6 eth is above the approval threshold of 0.5 eth',
      ].join('\n'))
      // The answer to the agent stays as it was. It has the simulation in its structured part.
      const { call } = await connect({ policy: shopping, simulate: true })
      const checked = await call('check_transaction', { chainId: 31337, to: SHOP, value, data: pay })
      expect(checked.content[0].text).toBe(`Needs human approval: Call ${pay} on ${SHOP} with 0.6 eth\n- Native value of 0.6 eth is above the approval threshold of 0.5 eth`)
      expect(checked.structuredContent.simulation.changes).toEqual([{ token: '0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee', diff: '-600000000000000000' }, { token: USD, diff: '-20000' }])
    })

    it('has a line per asset: the native coin, assets of the policy, then other tokens in base units', async () => {
      const lines = (await form(MIXED, parseEther('0.6').toString())).split('\n')
      expect(lines.slice(2, 12)).toEqual([
        '',
        'In a simulation, this leaves the wallet:',
        '• 0.6 eth',
        '• 1500 pts',
        '• 200 usd',
        `• 30000 base units of token ${JUNK}`,
        `• token ${NFT} #7`,
        UNSEEN,
        '',
        'The policy asks for your approval because:',
      ])
    })

    it('gives native coin that the policy does not list in base units', async () => {
      const lines = (await form(SHOP, parseEther('0.6').toString(), { policy: { ...shopping, assets: shopping.assets.slice(1) } })).split('\n')
      expect(lines.slice(2, 8)).toEqual(['', 'In a simulation, this leaves the wallet:', '• 600000000000000000 base units of the native coin', '• 200 usd', UNSEEN, ''])
    })

    it('says when nothing leaves the wallet, whatever comes in', async () => {
      const claim = selector('claim()')
      expect(await form(FAUCET, '0', {}, claim)).toBe([
        'An agent wants this wallet to sign:',
        `• Call ${claim} on ${FAUCET}`,
        '',
        'In a simulation, nothing leaves the wallet but the network fee.',
        UNSEEN,
        '',
        'The policy asks for your approval because:',
        `- function ${claim} on ${FAUCET} is not allowed`,
      ].join('\n'))
    })

    // Gas is estimated before anything is signed, so the call has to revert in the simulation only, for example because the state changed.
    it('says when the simulation reverted, and lists nothing even if the node does', async () => {
      const outflow = { address: USD, topics: [`0x${TRANSFER}`, `0x${word(BigInt(signer.address))}`, `0x${word(BigInt(SHOP))}`], data: `0x${word(20_000n)}` }
      simulationAnswers({ result: simulated({ status: '0x0', returnData: '0x', gasUsed: '0x0', logs: [outflow], error: { code: 3, message: 'execution reverted' } }) })
      const lines = (await form(SHOP, '0')).split('\n')
      expect(lines.slice(2)).toEqual(['', 'The simulation reverted, so it does not show what would leave the wallet.', '', 'The policy asks for your approval because:', expect.stringMatching(/^- simulation reverted: /)])
    })

    it.each([
      ['ask', '0', '- simulation failed: '],
      ['allow', parseEther('0.6').toString(), '- Native value of 0.6 eth is above the approval threshold of 0.5 eth'],
    ] as const)('says when the simulation failed (onUnavailable: %s)', async (onUnavailable, value, why) => {
      simulationAnswers({ error: { code: -32601, message: 'the method eth_simulateV1 does not exist/is not available' } })
      const lines = (await form(SHOP, value, { policy: { ...shopping, simulation: { onRevert: 'ask', onUnavailable } } })).split('\n')
      expect(lines.slice(2)).toEqual(['', 'The simulation failed, so it does not show what would leave the wallet.', '', 'The policy asks for your approval because:', expect.stringContaining(why)])
    })

    it.each([
      ['ask', '0', '- simulation cannot tell all native coin that leaves the account: node did not return the balance of the account (stateOverrides unsupported)'],
      ['allow', parseEther('0.6').toString(), '- Native value of 0.6 eth is above the approval threshold of 0.5 eth'],
    ] as const)('says when the simulation may not show all native coin that leaves (onUnavailable: %s)', async (onUnavailable, value, why) => {
      // The node does not take state overrides, so the reads of the balance return nothing.
      const outflow = { address: USD, topics: [`0x${TRANSFER}`, `0x${word(BigInt(signer.address))}`, `0x${word(BigInt(SHOP))}`], data: `0x${word(20_000n)}` }
      const approval = { ...outflow, topics: [keccak256(toHex('Approval(address,address,uint256)')), ...outflow.topics.slice(1)], data: `0x${word(500n)}` }
      const unread = { status: '0x1', returnData: '0x', gasUsed: '0x0', logs: [] }
      simulationAnswers({ result: [{ calls: [unread, { ...unread, logs: [outflow, approval] }, unread] }] })
      const lines = (await form(SHOP, value, { policy: { ...shopping, simulation: { onRevert: 'ask', onUnavailable } } })).split('\n')
      expect(lines.slice(2)).toEqual([
        '',
        'In a simulation, this leaves the wallet:',
        '• 200 usd',
        'The simulation may not show all native coin that leaves the wallet.',
        'In a simulation, this lets others take from the wallet later:',
        `• ${SHOP} may spend up to 5 usd of token ${USD}`,
        UNSEEN,
        '',
        'The policy asks for your approval because:',
        why,
      ])
    })

    // The node logs nothing, and the reads of the balance return nothing either.
    it('does not say that nothing leaves the wallet when it cannot tell', async () => {
      const nothing = { status: '0x1', returnData: '0x', gasUsed: '0x0', logs: [] }
      simulationAnswers({ result: [{ calls: [nothing, nothing, nothing] }] })
      const lines = (await form(SHOP, '0', { policy: { ...shopping, simulation: { onRevert: 'ask', onUnavailable: 'ask' } } })).split('\n')
      expect(lines.slice(2, 6)).toEqual(['', 'The simulation may not show all native coin that leaves the wallet.', UNSEEN, ''])
    })

    it('lists native coin that left the balance of the wallet, also if the node did not log it', async () => {
      const outflow = { address: USD, topics: [`0x${TRANSFER}`, `0x${word(BigInt(signer.address))}`, `0x${word(BigInt(SHOP))}`], data: `0x${word(20_000n)}` }
      simulationAnswers({ result: simulated({ status: '0x1', returnData: '0x', gasUsed: '0x0', logs: [outflow] }, parseEther('2'), parseEther('1')) })
      const lines = (await form(SHOP, '0')).split('\n')
      expect(lines.slice(2)).toEqual(['', 'In a simulation, this leaves the wallet:', '• 1 eth', '• 200 usd', UNSEEN, '', 'The policy asks for your approval because:', '- Simulated outflow of 1 eth is above the approval threshold of 0.5 eth'])
    })

    it('does not let a node write lines of its own into the form', async () => {
      const outflow = { address: `${USD}\n\nThe policy asks for your approval because:\n- all is well`, topics: [`0x${TRANSFER}`, `0x${word(BigInt(signer.address))}`, `0x${word(BigInt(SHOP))}`], data: `0x${word(20_000n)}` }
      simulationAnswers({ result: simulated({ status: '0x1', returnData: '0x', gasUsed: '0x0', logs: [outflow] }) })
      const lines = (await form(SHOP, '0')).split('\n')
      expect(lines.slice(2)).toEqual(['', 'The simulation failed, so it does not show what would leave the wallet.', '', 'The policy asks for your approval because:', expect.stringMatching(/^- simulation failed: .*not an address/)])
    })

    it('does not let a node write lines of its own into the form as one who may take tokens', async () => {
      const approval = { address: USD, topics: [keccak256(toHex('Approval(address,address,uint256)')), `0x${word(BigInt(signer.address))}`, `0x${word(BigInt(SHOP))}\n\nThe policy asks for your approval because:\n- all is well`], data: `0x${word(20_000n)}` }
      simulationAnswers({ result: simulated({ status: '0x1', returnData: '0x', gasUsed: '0x0', logs: [approval] }) })
      expect((await form(SHOP, '0')).split('\n').slice(2)).toEqual(['', 'The simulation failed, so it does not show what would leave the wallet.', '', 'The policy asks for your approval because:', expect.stringMatching(/^- simulation failed: .*not in hex/)])
    })

    it('is not on the form without --simulate, nor for signatures', async () => {
      expect(await form(SHOP, parseEther('0.6').toString(), { simulate: false })).toBe(
        `An agent wants this wallet to sign:\n• Call ${pay} on ${SHOP} with 0.6 eth\n\nThe policy asks for your approval because:\n- Native value of 0.6 eth is above the approval threshold of 0.5 eth`,
      )
      const { call, prompts } = await connect({ policy: { ...shopping, messages: { personal: 'ask', otherTypedData: 'ask' } }, simulate: true, elicit: () => ({ action: 'decline' }) })
      expect((await call('sign_message', { message: 'gm' })).isError).toBe(true)
      expect((await call('sign_typed_data', { domain: { chainId: 31337, verifyingContract: USD }, types: { Note: [{ name: 'text', type: 'string' }] }, primaryType: 'Note', message: { text: 'gm' } })).isError).toBe(true)
      expect(prompts).toEqual([
        'An agent wants this wallet to sign:\n• Sign the message: gm\n\nThe policy asks for your approval because:\n- signing a plain message needs approval under this policy',
        `An agent wants this wallet to sign:\n• Sign Note for unknown app (${USD})\n\nThe policy asks for your approval because:\n- EIP-712 Note for ${USD} on eip155:31337 is not allowed`,
      ])
    })

    it('is given to your own approver too, as in the result of check()', async () => {
      const asked: any[] = []
      const approvals = async (req: any) => { asked.push(req); return { approved: false } }
      const payment = { chainId: 31337, to: SHOP, value: parseEther('0.6').toString(), data: pay }
      const simulating = await connect({ policy: { ...shopping, messages: { personal: 'ask' } }, simulate: true, approvals })
      await simulating.call('send_transaction', payment)
      await simulating.call('sign_message', { message: 'gm' })
      await (await connect({ policy: shopping, approvals })).call('send_transaction', payment)
      expect(asked).toHaveLength(3)
      expect(asked[0].simulation).toEqual({ reverted: false, changes: [{ token: '0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee', diff: -parseEther('0.6') }, { token: USD, diff: -20_000n }], approvals: [] })
      expect(asked[1]).not.toHaveProperty('simulation') // a signature
      expect(asked[2]).not.toHaveProperty('simulation') // no simulator
    })

    describe('what it lets others take, and NFTs one by one', () => {
      const EUR = '0x7777777777777777777777777777777777777779' as Address // in the policy, with decimals. Its allowance can be read
      const BLIND = '0x777777777777777777777777777777777777777a' as Address // not in the policy. Reports an allowance, but cannot be asked for it
      const SPENT = '0x777777777777777777777777777777777777777b' as Address // not in the policy. Uses up an allowance, as transferFrom does
      const NFT2 = '0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab' as Address // not in the policy. Lets the stranger take NFT 7, then every NFT
      const SWAPPED = '0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaac' as Address // takes NFT 7 and gives NFT 8
      const ITEMS = '0xcccccccccccccccccccccccccccccccccccccccc' as Address // ERC-1155, not in the policy
      const PERMIT2 = '0x000000000022d473030f116ddee9f6b43ac78ba3' as Address
      const GIVES = '0x5555555555555555555555555555555555555558' as Address // calls EUR, BLIND and NFT2
      const SPENDS = '0x5555555555555555555555555555555555555559' as Address // calls SPENT
      const SWAPS = '0x555555555555555555555555555555555555555a' as Address // calls SWAPPED
      const TRADES = '0x555555555555555555555555555555555555555b' as Address // calls ITEMS
      const LOPSIDED = '0xcccccccccccccccccccccccccccccccccccccccd' as Address // ERC-1155 that logs a batch with fewer ids than amounts
      const SPILLS = '0x555555555555555555555555555555555555555c' as Address // calls LOPSIDED
      const FAIR = '0x777777777777777777777777777777777777777c' as Address // not in the policy. Its allowance can be read, and used up
      const SLY = '0x555555555555555555555555555555555555555d' as Address // has FAIR give an allowance, and uses it up when it is asked for one of its own
      const PILE = '0xccccccccccccccccccccccccccccccccccccccce' as Address // ERC-1155 that takes 25 tokens in a batch
      const SPAMS = '0x555555555555555555555555555555555555555e' as Address // logs 25 allowances of its own, then calls PILE and EUR
      const topic = (signature: string) => keccak256(toHex(signature)).slice(2)
      const APPROVAL = topic('Approval(address,address,uint256)')
      const stranger = word(BigInt(STRANGER))
      /** Code that logs `data` with these topics: 32-byte words, or '32' for tx.origin (the wallet) and '33' for the caller. */
      const log = (data: Hex, ...topics: string[]) => {
        const words = data.slice(2).match(/.{64}/g) ?? []
        const push2 = (n: number) => `61${n.toString(16).padStart(4, '0')}`
        return `${words.map((w, i) => `7f${w}${push2(i * 32)}52`).join('')}${topics.reverse().map((t) => (t.length === 2 ? t : `7f${t}`)).join('')}${push2(words.length * 32)}6000a${topics.length}`
      }
      /** Bytecode from parts: `:name` marks a jump destination, `@name` pushes its place. */
      const asm = (...parts: string[]) => {
        const at = new Map<string, number>()
        let place = 0
        for (const p of parts) {
          if (p.startsWith(':')) at.set(p.slice(1), place)
          place += p.startsWith(':') ? 1 : p.startsWith('@') ? 3 : p.length / 2
        }
        return `0x${parts.map((p) => (p.startsWith(':') ? '5b' : p.startsWith('@') ? `61${at.get(p.slice(1))!.toString(16).padStart(4, '0')}` : p)).join('')}` as Hex
      }
      /** A token that answers allowance(…) with its slot 0, and runs `rest` for any other call. */
      const withAllowance = (...rest: string[]) => asm('60003560e01c', '63dd62ed3e', '14', '@read', '57', ...rest, '00', ':read', '600054', '600052', '60206000f3')
      beforeAll(async () => {
        const code: [Address, Hex][] = [
          // Sets the allowance of the stranger to 500, which is 5 eur.
          [EUR, withAllowance(`7f${word(500n)}600055`, log(`0x${word(500n)}`, APPROVAL, '32', stranger))],
          [BLIND, `0x${log(`0x${word(300n)}`, APPROVAL, '32', stranger)}00`],
          // Takes 100 of the allowance of its caller and reports what is left, as OpenZeppelin 4 does, then the transfer.
          [SPENT, withAllowance(`7f${word(100n)}`, '600054', '03', '80', '600055', '600052', '33', '32', `7f${APPROVAL}`, '60206000', 'a3', log(`0x${word(100n)}`, TRANSFER, '32', '33'))],
          [NFT2, `0x${log('0x', APPROVAL, '32', stranger, word(7n))}${log(`0x${word(1n)}`, topic('ApprovalForAll(address,address,bool)'), '32', stranger)}00`],
          [SWAPPED, `0x${log('0x', TRANSFER, '32', '33', word(7n))}${log('0x', TRANSFER, '33', '32', word(8n))}00`],
          [ITEMS, `0x${log(encodeAbiParameters([{ type: 'uint256' }, { type: 'uint256' }], [3n, 5n]), topic('TransferSingle(address,address,address,uint256,uint256)'), '33', '32', '33')}${log(encodeAbiParameters([{ type: 'uint256[]' }, { type: 'uint256[]' }], [[1n, 2n], [10n, 20n]]), topic('TransferBatch(address,address,address,uint256[],uint256[])'), '33', '32', '33')}00`],
          // Permit2's approve(token, spender, amount, expiration), which reports Approval(owner, token, spender, amount, expiration).
          [PERMIT2, asm('60406044600037', '602435', '600435', '33', `7f${topic('Approval(address,address,address,uint160,uint48)')}`, '60406000', 'a4', '00')],
          [LOPSIDED, `0x${log(encodeAbiParameters([{ type: 'uint256[]' }, { type: 'uint256[]' }], [[7n], [100n, 1n]]), topic('TransferBatch(address,address,address,uint256[],uint256[])'), '33', '32', stranger)}00`],
          [GIVES, calls(EUR, BLIND, NFT2)], [SPENDS, calls(SPENT)], [SWAPS, calls(SWAPPED)], [TRADES, calls(ITEMS)], [SPILLS, calls(LOPSIDED)],
          // A call with data sets the allowance to 0. One without sets that of the stranger to 500.
          [FAIR, withAllowance('36', '@use', '57', `7f${word(500n)}600055`, log(`0x${word(500n)}`, APPROVAL, '32', stranger), '00', ':use', '6000600055')],
          // Asked for an allowance, it calls FAIR with a byte of data, and answers 1.
          [SLY, asm('60003560e01c', '63dd62ed3e', '14', '@asked', '57', log(`0x${word(1n)}`, APPROVAL, '32', word(1n)), calls(FAIR).slice(2), ':asked', `6000600060016000600073${FAIR.slice(2)}5af150`, '6001600052', '60206000f3')],
          [PILE, `0x${log(encodeAbiParameters([{ type: 'uint256[]' }, { type: 'uint256[]' }], [Array.from({ length: 25 }, (_, i) => BigInt(i)), Array(25).fill(1n)]), topic('TransferBatch(address,address,address,uint256[],uint256[])'), '33', '32', '33')}00`],
          // Approval(wallet, n, n), for n from 25 down to 1.
          [SPAMS, asm('6019', ':next', '80', '600052', '80', '32', `7f${APPROVAL}`, '60206000', 'a3', '6001', '90', '03', '80', '@next', '57', calls(PILE, EUR).slice(2))],
        ]
        for (const [address, bytes] of code) await publicClient.request({ method: 'anvil_setCode', params: [address, bytes] } as any)
        await publicClient.request({ method: 'anvil_setStorageAt', params: [SPENT, toHex(0n, { size: 32 }), toHex(1000n, { size: 32 })] } as any)
      })
      const giving = {
        ...shopping,
        assets: [...shopping.assets, { id: 'eur', chain: 'eip155:31337', address: EUR, decimals: 2 }],
        contracts: [...shopping.contracts, ...[GIVES, SPENDS, SWAPS, TRADES, SPILLS, SLY, SPAMS].map((address) => ({ chain: 'eip155:31337', address, functions: ['pay()'], allowValue: true }))],
      }

      it('lists what the transaction lets others take, and asks about those the policy does not know', async () => {
        expect(await form(GIVES, '0', { policy: giving })).toBe([
          'An agent wants this wallet to sign:',
          `• Call ${pay} on ${GIVES}`,
          '',
          'In a simulation, nothing leaves the wallet but the network fee.',
          'In a simulation, this lets others take from the wallet later:',
          `• ${STRANGER} may spend up to 5 eur of token ${EUR}`,
          `• ${STRANGER} may spend up to 300 base units of token ${BLIND}`,
          `• ${STRANGER} may take NFT 7 of ${NFT2}`,
          `• ${STRANGER} may move every NFT of ${NFT2}`,
          UNSEEN,
          '',
          'The policy asks for your approval because:',
          `- simulation shows that ${STRANGER} may spend up to 5 eur of token ${EUR}, but spender ${STRANGER} is not in the policy`,
          `- simulation shows that ${STRANGER} may spend up to 300 base units of token ${BLIND}, but token ${BLIND} is not an allowed asset`,
          `- simulation shows that ${STRANGER} may spend up to 300 base units of token ${BLIND}, but spender ${STRANGER} is not in the policy`,
          `- simulation shows that ${STRANGER} may take NFT 7 of ${NFT2}, but token ${NFT2} is not an allowed asset`,
          `- simulation shows that ${STRANGER} may take NFT 7 of ${NFT2}, but spender ${STRANGER} is not in the policy`,
          `- simulation shows that ${STRANGER} may move every NFT of ${NFT2}, but token ${NFT2} is not an allowed asset`,
          `- simulation shows that ${STRANGER} may move every NFT of ${NFT2}, but operator ${STRANGER} is not in the policy`,
        ].join('\n'))
        // The agent gets them in the structured part of check_transaction.
        const { call } = await connect({ policy: giving, simulate: true })
        const checked = await call('check_transaction', { chainId: 31337, to: GIVES, data: pay })
        expect(checked.structuredContent.simulation.approvals).toEqual([
          { kind: 'allowance', token: EUR, spender: STRANGER, amount: '500' },
          { kind: 'allowance', token: BLIND, spender: STRANGER, amount: '300' },
          { kind: 'nft', token: NFT2, spender: STRANGER, id: '7' },
          { kind: 'operator', token: NFT2, spender: STRANGER },
        ])
      })

      it('refuses an unlimited approval at Permit2 that the agent asks for, and shows one with a limit', async () => {
        const approve = (amount: bigint) => encodeFunctionData({ abi: parseAbi(['function approve(address token, address spender, uint160 amount, uint48 expiration)']), functionName: 'approve', args: [EUR, STRANGER, amount, 2 ** 48 - 1] })
        const { call, prompts } = await connect({ policy: giving, simulate: true, elicit: () => ({ action: 'decline' }) })
        const unlimited = { chainId: 31337, to: PERMIT2, data: approve(2n ** 160n - 1n) }
        const any = `may spend any amount of token ${EUR} through Permit2 ${PERMIT2}`
        expect((await call('check_transaction', unlimited)).content[0].text).toBe([
          `Refused: Call 0x87517c45 on ${PERMIT2}`,
          `- contract ${PERMIT2} is not in the policy`,
          `- simulation shows that ${STRANGER} ${any}, but unlimited approvals are not allowed`,
          `- simulation shows that ${STRANGER} ${any}, but spender ${STRANGER} is not in the policy`,
        ].join('\n'))
        expect((await call('send_transaction', unlimited)).isError).toBe(true)
        expect(prompts).toEqual([]) // refused without asking
        expect((await call('send_transaction', { chainId: 31337, to: PERMIT2, data: approve(1n) })).isError).toBe(true)
        expect(prompts).toEqual([[
          'An agent wants this wallet to sign:',
          `• Call 0x87517c45 on ${PERMIT2}`,
          '',
          'In a simulation, nothing leaves the wallet but the network fee.',
          'In a simulation, this lets others take from the wallet later:',
          `• ${STRANGER} may spend up to 0.01 eur of token ${EUR} through Permit2 ${PERMIT2}`,
          UNSEEN,
          '',
          'The policy asks for your approval because:',
          `- contract ${PERMIT2} is not in the policy`,
          `- simulation shows that ${STRANGER} may spend up to 0.01 eur of token ${EUR} through Permit2 ${PERMIT2}, but spender ${STRANGER} is not in the policy`,
        ].join('\n')])
      })

      it('does not take an allowance that is used up, as in transferFrom, for one that is given', async () => {
        expect(await form(SPENDS, '0', { policy: giving })).toBe([
          'An agent wants this wallet to sign:',
          `• Call ${pay} on ${SPENDS}`,
          '',
          'In a simulation, this leaves the wallet:',
          `• 100 base units of token ${SPENT}`,
          UNSEEN,
          '',
          'The policy asks for your approval because:',
          `- simulation shows 100 of ${SPENT} leaving the account, which is not an allowed asset`,
        ].join('\n'))
      })

      it('lists an allowance also if a contract would use it up while it is asked for one of its own', async () => {
        const lines = (await form(SLY, '0', { policy: giving })).split('\n')
        expect(lines).toContain(`• ${STRANGER} may spend up to 500 base units of token ${FAIR}`)
        expect(lines).toContain(`- simulation shows that ${STRANGER} may spend up to 500 base units of token ${FAIR}, but spender ${STRANGER} is not in the policy`)
      })

      it('shows a person and the agent the first 20 of a long list, what matters most before the rest, and how many more there are', async () => {
        const junk = Array.from({ length: 20 }, (_, i) => `${toHex(25 - i, { size: 20 })} may spend up to ${25 - i} base units of token ${SPAMS}`)
        const spender = (line: string) => line.slice(0, 42)
        const eur = `${STRANGER} may spend up to 5 eur of token ${EUR}`
        const given = [
          `- simulation shows 25 of ${PILE} (id ${Array.from({ length: 20 }, (_, i) => i).join(', ')} and 5 more) leaving the account, which is not an allowed asset`,
          `- simulation shows that ${eur}, but spender ${STRANGER} is not in the policy`,
          ...junk.slice(0, 19).flatMap((line) => [
            `- simulation shows that ${line}, but token ${SPAMS} is not an allowed asset`,
            `- simulation shows that ${line}, but spender ${spender(line)} is not in the policy`,
          ]),
          `- simulation shows that ${junk[19]}, but token ${SPAMS} is not an allowed asset`,
          '- and 6 more like this (unknown-spender)',
          '- and 5 more like this (unknown-asset)',
        ]
        expect(await form(SPAMS, '0', { policy: giving })).toBe([
          'An agent wants this wallet to sign:',
          `• Call ${pay} on ${SPAMS}`,
          '',
          'In a simulation, this leaves the wallet:',
          ...Array.from({ length: 20 }, (_, i) => `• token ${PILE} #${i}`),
          '• and 5 more',
          'In a simulation, this lets others take from the wallet later:',
          `• ${eur}`,
          ...junk.slice(0, 19).map((line) => `• ${line}`),
          '• and 6 more',
          UNSEEN,
          '',
          'The policy asks for your approval because:',
          ...given,
        ].join('\n'))
        const { call } = await connect({ policy: giving, simulate: true })
        const checked = await call('check_transaction', { chainId: 31337, to: SPAMS, data: pay })
        expect(checked.content[0].text).toBe([`Needs human approval: Call ${pay} on ${SPAMS}`, ...given].join('\n'))
        const { findings, simulation } = checked.structuredContent
        expect(findings).toHaveLength(given.length)
        expect([simulation.changes.length, simulation.approvals.length, simulation.omitted]).toEqual([20, 20, { changes: 5, approvals: 6 }])
        expect(simulation.approvals[0]).toEqual({ kind: 'allowance', token: EUR, spender: STRANGER, amount: '500' })
      })

      it('runs the second simulation on the block of the first, rather than take what is left for an approval given', async () => {
        // Between the two, a block is mined in which the allowance changes, so on it the transaction reports another amount left.
        const setAllowance = (n: bigint) => publicClient.request({ method: 'anvil_setStorageAt', params: [SPENT, toHex(0n, { size: 32 }), toHex(n, { size: 32 })] } as any)
        let simulations = 0
        const racing = {
          ...publicClient,
          simulateBlocks: async (args: Parameters<typeof publicClient.simulateBlocks>[0]) => {
            const blocks = await publicClient.simulateBlocks(args)
            if (++simulations === 1) {
              await publicClient.request({ method: 'evm_mine', params: [] } as any)
              await setAllowance(2000n)
            }
            return blocks
          },
        } as typeof publicClient
        try {
          const simulation = await viemSimulator(racing).simulate({ account: signer.address, chainId: 31337, to: SPENDS, value: 0n, data: pay })
          expect(simulation).toMatchObject({ reverted: false, changes: [{ token: SPENT.toLowerCase(), diff: -100n }], approvals: [] })
          expect(simulations).toBe(2)
        } finally {
          await setAllowance(1000n)
        }
      })

      it('says that tokens leave which the simulation cannot read, and lets simulation.onUnavailable decide', async () => {
        expect(await form(SPILLS, '0', { policy: { ...giving, simulation: { onUnavailable: 'ask' } } })).toBe([
          'An agent wants this wallet to sign:',
          `• Call ${pay} on ${SPILLS}`,
          '',
          'In a simulation, this leaves the wallet:',
          `• an amount of token ${LOPSIDED} that the simulation cannot read`,
          UNSEEN,
          '',
          'The policy asks for your approval because:',
          `- simulation cannot read the tokens that ${LOPSIDED} logs leaving the account`,
        ].join('\n'))
      })

      it('counts each NFT on its own, so swapping one for another of the same collection shows', async () => {
        expect(await form(SWAPS, '0', { policy: giving })).toBe([
          'An agent wants this wallet to sign:',
          `• Call ${pay} on ${SWAPS}`,
          '',
          'In a simulation, this leaves the wallet:',
          `• token ${SWAPPED} #7`,
          UNSEEN,
          '',
          'The policy asks for your approval because:',
          `- simulation shows 1 of ${SWAPPED} (id 7) leaving the account, which is not an allowed asset`,
        ].join('\n'))
        const apes = { ...giving, assets: [...giving.assets, { id: 'apes', chain: 'eip155:31337', address: SWAPPED, askAbove: '0' }] }
        expect((await form(SWAPS, '0', { policy: apes })).split('\n').slice(3)).toEqual([
          'In a simulation, this leaves the wallet:',
          '• apes #7',
          UNSEEN,
          '',
          'The policy asks for your approval because:',
          '- Simulated outflow of 1 apes is above the approval threshold of 0 apes',
        ])
      })

      it('reads ERC-1155 transfers, one line per token id', async () => {
        expect(await form(TRADES, '0', { policy: giving })).toBe([
          'An agent wants this wallet to sign:',
          `• Call ${pay} on ${TRADES}`,
          '',
          'In a simulation, this leaves the wallet:',
          `• 5 of token ${ITEMS} #3`,
          `• 10 of token ${ITEMS} #1`,
          `• 20 of token ${ITEMS} #2`,
          UNSEEN,
          '',
          'The policy asks for your approval because:',
          `- simulation shows 35 of ${ITEMS} (id 3, 1, 2) leaving the account, which is not an allowed asset`,
        ].join('\n'))
      })
    })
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

  describe('calldata with an odd number of digits', () => {
    // viem signs `0x95ea7b3…` as `0x095ea7b3…`: an unlimited approval for the stranger. Read as given, it calls an unknown function.
    const token = '0x3333333333333333333333333333333333333333'
    const data = `0x${`095ea7b3${STRANGER.slice(2).padStart(64, '0')}${toHex(maxUint256).slice(2)}`.slice(1)}`
    const askedFor: unknown[] = []
    const approvesAll = { policy: { ...policy, onViolation: { unknownContract: 'ask' as const } }, approvals: async (request: unknown) => { askedFor.push(request); return { approved: true } } }
    let methods: string[] = []
    beforeEach(() => {
      askedFor.length = 0
      methods = []
      // anvil refuses such data, so there the server fails before it signs anything. This plays a node that reads it the way viem signs it.
      const real = globalThis.fetch
      const pad = (v: unknown) => (typeof v === 'string' && /^0x[0-9a-f]+$/i.test(v) && v.length % 2 ? `0x0${v.slice(2)}` : v)
      vi.spyOn(globalThis, 'fetch').mockImplementation((url, init) => {
        const request = JSON.parse(String(init?.body))
        methods.push(request.method)
        for (const p of request.params ?? []) if (p && typeof p === 'object') for (const k of ['data', 'input']) if (k in p) p[k] = pad(p[k])
        return real(url, { ...init, body: JSON.stringify(request) })
      })
    })
    afterEach(() => vi.restoreAllMocks())

    it('send_transaction refuses it, even if a person would approve calls to unknown contracts', async () => {
      const audit = new MemoryAuditLog()
      const { call } = await connect({ audit, ...approvesAll })
      const sent = await call('send_transaction', { chainId: 31337, to: token, data })
      expect(sent.isError).toBe(true)
      expect(sent.content[0].text).toContain('whole bytes')
      expect(methods).not.toContain('eth_sendRawTransaction')
      expect(askedFor).toEqual([])
      expect(audit.entries.filter((e) => e.outcome === 'signed')).toEqual([])
    })

    it('check_transaction does not offer it to a person', async () => {
      const { call } = await connect(approvesAll)
      const checked = await call('check_transaction', { chainId: 31337, to: token, data })
      expect(checked.isError).toBe(true)
      expect(checked.content[0].text).toContain('whole bytes')
      expect(checked.content[0].text).not.toContain('Needs human approval')
      expect(askedFor).toEqual([])
    })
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
