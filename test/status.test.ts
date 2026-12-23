import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { spawn, spawnSync, type ChildProcess } from 'node:child_process'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Client } from '@modelcontextprotocol/sdk/client/index.js'
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js'
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js'
import { concatHex, createPublicClient, createWalletClient, defineChain, encodeFunctionData, erc20Abi, http, parseAbi, parseEther, toHex, type Address, type Hex } from 'viem'
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts'
import { createMcpServer, type McpOptions } from '../src/mcp.js'
import { FileAuditLog, MemoryAuditLog, type AuditEntry } from '../src/index.js'

const TMP = await mkdtemp(join(tmpdir(), 'txfence-status-'))
afterAll(() => rm(TMP, { recursive: true, force: true }))

// Local anvil only, with its public test keys.
const hasAnvil = spawnSync('anvil', ['--version']).status === 0
const PORT = Number(process.env.TXFENCE_TEST_PORT) || 20545 + Math.floor(Math.random() * 1000)
const RPC = `http://127.0.0.1:${PORT}`
const KEY = '0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d' // anvil account #1
const signer = privateKeyToAccount(KEY)
const otherSigner = privateKeyToAccount('0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a') // anvil account #2
const FRIEND = '0x90F79bf6EB2c4f870365E785982E1f101E93b906' as Address // anvil account #3
const SHOP = '0x9999999999999999999999999999999999999999' as Address
const STRANGER = '0x6666666666666666666666666666666666666666' as Address
const TOKEN = '0x3333333333333333333333333333333333333333' as Address
const ROUTER = '0x4444444444444444444444444444444444444444' as Address
const chain = defineChain({ id: 31337, name: 'anvil', nativeCurrency: { name: 'ETH', symbol: 'ETH', decimals: 18 }, rpcUrls: { default: { http: [RPC] } } })
const publicClient = createPublicClient({ chain, transport: http() })
const node = (method: string, params: unknown[] = []) => publicClient.request({ method, params } as any) as Promise<any>
const mine = (blocks = 1) => node('anvil_mine', [toHex(blocks)])
/** From now on, an equal payment gets another fee, and so another hash. */
const changeFee = async () => { await node('anvil_setNextBlockBaseFeePerGas', [toHex(fee += 1_000_000_000)]); await mine() }
let fee = 2_000_000_000
const balance = (address = FRIEND) => publicClient.getBalance({ address })
const nextNonce = () => publicClient.getTransactionCount({ address: signer.address })
/** Whether a contract takes payments and calls. If not, they fail on chain. */
const takes = (contract: Address, yes: boolean) => node('anvil_setCode', [contract, yes ? '0x00' : '0x60006000fd'])
const shopTakes = (yes: boolean) => takes(SHOP, yes)

const policy = {
  version: 1 as const,
  chains: ['eip155:31337'],
  assets: [{ id: 'eth', chain: 'eip155:31337', decimals: 18, perTx: parseEther('1').toString() }, { id: 'usd', chain: 'eip155:31337', address: TOKEN, decimals: 6 }],
  recipients: [{ address: FRIEND, label: 'friend' }, { address: SHOP, label: 'shop' }],
  contracts: [{ chain: 'eip155:31337', address: ROUTER, functions: ['swap(uint256)'], allowValue: true }],
}

/** A log that can be read back, like one in a database. */
class Database extends MemoryAuditLog {
  async read(): Promise<AuditEntry[]> { return this.entries }
}

async function connect(opts: Partial<McpOptions> = {}) {
  const { server } = createMcpServer({ signer, policy, rpc: { 31337: RPC }, waitForReceipt: false, ...opts })
  const client = new Client({ name: 'test-agent', version: '1.0.0' })
  const [a, b] = InMemoryTransport.createLinkedPair()
  await Promise.all([server.connect(a), client.connect(b)])
  const call = async (name: string, args: Record<string, unknown> = {}) => (await client.callTool({ name, arguments: args })) as { isError?: boolean; content: { text: string }[]; structuredContent?: any }
  return { client, call }
}

/** Stands between the server and the node. What `rule` returns is the answer instead of the node's. */
function between(rule: (method: string, params: any[]) => { result: unknown } | { error: { code: number; message: string } } | 'lost' | undefined) {
  const real = globalThis.fetch
  return vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init) => {
    const { id, method, params = [] } = JSON.parse(String(init?.body))
    const answer = rule(method, params)
    if (answer === 'lost') throw new TypeError('fetch failed')
    return answer ? Response.json({ jsonrpc: '2.0', id, ...answer }) : real(url, init)
  })
}
const byNonce = (method: string) => method === 'eth_getTransactionBySenderAndNonce'
const past = (method: string, params: any[]) => method === 'eth_getTransactionCount' && params[1].startsWith('0x')
const noSuchMethod = { error: { code: -32601, message: 'the method does not exist' } }
const forgotten = { error: { code: -32000, message: 'missing trie node' } }

/** A wallet that keeps its audit log in a file. */
async function wallet(opts: Partial<McpOptions> = {}) {
  const path = join(await mkdtemp(join(TMP, 'wallet-')), 'audit.jsonl')
  const start = () => connect({ audit: new FileAuditLog(path), ...opts })
  const { call } = await start()
  return {
    path,
    /** Returns the hash. If the payment gets `lost`, the connection breaks before the node has it. */
    async pay(value: bigint, { lost = false, to = FRIEND, data }: { lost?: boolean; to?: Address; data?: Hex } = {}): Promise<Hex> {
      const spy = lost ? between((method) => (method === 'eth_sendRawTransaction' ? 'lost' : undefined)) : undefined
      const { structuredContent } = await call('send_transaction', { chainId: 31337, to, value: value.toString(), data })
      spy?.mockRestore()
      return structuredContent.hash
    },
    /** Asks this server, and then one that was started later with the same log. Both have to say the same. */
    async status(hash: Hex) {
      const now = await call('transaction_status', { hash })
      expect(await (await start()).call('transaction_status', { hash })).toEqual(now)
      return { isError: now.isError, text: now.content[0].text, result: now.structuredContent }
    },
    /** Makes these entries of the log, or all, as version 0.1.2 wrote them. A database can have null for what is missing. */
    async asOldVersion(which?: number[], missing?: null) {
      const entries = await new FileAuditLog(path).read()
      expect(entries.every((e) => e.nonce !== undefined && e.callHash !== undefined)).toBe(true)
      const old = entries.map(({ nonce, callHash, ...entry }, i) => (!which || which.includes(i) ? { ...entry, nonce: missing, callHash: missing } : { ...entry, nonce, callHash }))
      await writeFile(path, old.map((entry) => JSON.stringify(entry) + '\n').join(''))
    },
  }
}

/** The owner uses the same key in another wallet, with a higher fee. */
async function inAnotherWallet(nonce: number, to: Address, value: bigint, data?: Hex): Promise<Hex> {
  const fee = (await publicClient.estimateFeesPerGas()).maxFeePerGas * 10n
  return createWalletClient({ account: signer, chain, transport: http() }).sendTransaction({ to, value, data, nonce, maxFeePerGas: fee, maxPriorityFeePerGas: fee })
}
const cancel = (nonce: number) => inAnotherWallet(nonce, signer.address, 0n)
const tokens = (amount: bigint) => ({ to: TOKEN, data: encodeFunctionData({ abi: erc20Abi, functionName: 'transfer', args: [FRIEND, amount] }) })
const swap = (amount: bigint) => ({ to: ROUTER, data: encodeFunctionData({ abi: parseAbi(['function swap(uint256)']), args: [amount] }) })

/** Lets a minute and more go by for the server. */
const pass = async (seconds: number) => { for (let i = 0; i < seconds; i++) await vi.advanceTimersByTimeAsync(1_000) }
const fakeTime = () => vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'Date'], shouldAdvanceTime: true })

const PAY_AGAIN = /can be sent again/
const DO_NOT = /do not send it again/i

describe.skipIf(!hasAnvil)('transaction_status', () => {
  let anvil: ChildProcess
  beforeAll(async () => {
    anvil = spawn('anvil', ['--port', String(PORT), '--silent', '--no-mining'], { stdio: 'ignore' })
    for (let i = 0; i < 50; i++) {
      try {
        // Its clock can be a second slow, and then a block would seem older than a payment that was signed just before.
        await node('evm_increaseTime', [60])
        return
      } catch {
        await new Promise((r) => setTimeout(r, 100))
      }
    }
    throw new Error('anvil did not start')
  })
  afterAll(() => anvil?.kill())
  beforeEach(async () => {
    await node('anvil_dropAllTransactions')
    for (const contract of [TOKEN, ROUTER, SHOP]) await takes(contract, true)
  })
  afterEach(() => {
    vi.useRealTimers()
    vi.restoreAllMocks()
  })

  it('is a read-only tool, and send_transaction points to it', async () => {
    const { client } = await connect()
    const { tools } = await client.listTools()
    expect(tools.find((t) => t.name === 'transaction_status')?.annotations?.readOnlyHint).toBe(true)
    expect(tools.find((t) => t.name === 'send_transaction')?.description).toContain('transaction_status')
    const spy = between((method) => (method === 'eth_sendRawTransaction' ? 'lost' : undefined))
    const { call } = await connect()
    expect((await call('send_transaction', { chainId: 31337, to: FRIEND, value: '5' })).content[0].text).toContain('transaction_status')
    spy.mockRestore()
  })

  it('follows a payment until it is in a block', async () => {
    const { pay, status } = await wallet()
    const before = await balance()
    const hash = await pay(parseEther('0.1'))
    const waiting = await status(hash)
    expect(waiting.isError).toBeFalsy()
    expect(waiting.text).toMatch(/^Not confirmed yet/)
    expect(waiting.text).toMatch(DO_NOT)
    expect(waiting.result).toMatchObject({ hash, status: 'pending' })
    await mine()
    const paid = await status(hash)
    expect((await balance()) - before).toBe(parseEther('0.1'))
    expect(paid.text).toMatch(/^Confirmed in block/)
    expect(paid.text).toContain(`Send 0.1 eth to ${FRIEND.toLowerCase()}`)
    expect(paid.text).not.toMatch(PAY_AGAIN)
    expect(paid.result).toMatchObject({ hash, status: 'success', blockNumber: String(await publicClient.getBlockNumber({ cacheTime: 0 })) })
  })

  it('says that a payment failed on chain', async () => {
    const { pay, status } = await wallet()
    const before = await balance(SHOP)
    const hash = await pay(5n, { to: SHOP })
    await shopTakes(false)
    await mine()
    const { text, result } = await status(hash)
    expect((await balance(SHOP)) - before).toBe(0n)
    expect(text).toMatch(/^Reverted in block/)
    expect(text).toContain('nothing was paid')
    expect(text).not.toMatch(PAY_AGAIN) // it would probably fail again
    expect(result).toMatchObject({ hash, status: 'reverted' })
    expect(result.equalPayments).toBeUndefined()
  })

  it('says what was signed, and when', async () => {
    const { path, pay, status } = await wallet()
    const nonce = await nextNonce()
    const [hash, free] = [await pay(parseEther('0.2'), swap(1n)), await pay(0n, swap(1n))]
    const [{ at }] = await new FileAuditLog(path).read()
    const { text, result } = await status(hash)
    expect(text).toMatch(new RegExp(`\nSigned ${at}: Call 0x[0-9a-f]{8} on ${ROUTER} with 0.2 eth$`))
    expect(result).toMatchObject({ nonce, signedAt: at, intents: [{ kind: 'contract-call', to: ROUTER, value: parseEther('0.2').toString() }] })
    expect((await status(free)).text).toMatch(new RegExp(`: Call 0x[0-9a-f]{8} on ${ROUTER}$`))
  })

  it('does not call a payment failed because the node does not know it: it can still go through', async () => {
    const { pay, status } = await wallet()
    let raw: Hex | undefined
    const spy = between((method, params) => { if (method !== 'eth_sendRawTransaction') return; raw = params[0]; return 'lost' })
    const nonce = await nextNonce()
    const hash = await pay(5n)
    spy.mockRestore()
    await mine(3)
    const { isError, text, result } = await status(hash)
    expect(isError).toBeFalsy()
    expect(text).toMatch(/^Not known yet/)
    expect(text).toMatch(DO_NOT)
    expect(text).toContain('after the next transaction from this wallet')
    expect(text).not.toContain('used') // a used nonce alone does not mean that it was not paid
    expect(result).toMatchObject({ hash, status: 'unknown', nonce })
    await node('eth_sendRawTransaction', [raw])
    await mine()
    expect((await status(hash)).result).toMatchObject({ hash, status: 'success' })
  })

  describe('when another transaction used the nonce of a payment', () => {
    /** All ways in which a node can tell which transaction used a nonce. `own` is the payment, as the node had it before. */
    const nodes: [string, (own: unknown) => Parameters<typeof between>[0]][] = [
      ['a node that can look it up', () => () => undefined],
      ['a node that only knows the past', () => (method) => (byNonce(method) ? noSuchMethod : undefined)],
      ['a node that still has the payment itself waiting', (own) => (method) => (byNonce(method) ? { result: own } : undefined)],
    ]
    /** Someone else's transaction with the same nonce, ahead of ours in the next block. */
    async function noise(nonce: number) {
      const account = privateKeyToAccount(generatePrivateKey())
      await node('anvil_setBalance', [account.address, toHex(parseEther('1'))])
      await node('anvil_setNonce', [account.address, toHex(nonce)])
      const fee = (await publicClient.estimateFeesPerGas()).maxFeePerGas * 100n
      await createWalletClient({ account, chain, transport: http() }).sendTransaction({ to: STRANGER, value: 1n, nonce, maxFeePerGas: fee, maxPriorityFeePerGas: fee })
    }

    it.each(nodes)('says that a payment was not made if the owner cancelled it: %s', async (_, rule) => {
      const { pay, status } = await wallet()
      const before = await balance()
      const nonce = await nextNonce()
      const hash = await pay(5n)
      const own = await node('eth_getTransactionByHash', [hash])
      const other = await cancel(nonce)
      await noise(nonce)
      await mine(20)
      between(rule(own))
      const { isError, text, result } = await status(hash)
      expect((await balance()) - before).toBe(0n)
      expect(isError).toBeFalsy()
      expect(text).toMatch(/^Not executed/)
      expect(text).toMatch(PAY_AGAIN)
      expect(result).toMatchObject({ hash, status: 'replaced', replacedBy: other, blockNumber: String((await publicClient.getTransactionReceipt({ hash: other })).blockNumber) })
    })

    it('finds the other transaction as long as the node still has the state of that time', async () => {
      const { pay, status } = await wallet()
      const nonce = await nextNonce()
      const hash = await pay(5n)
      const other = await cancel(nonce)
      await mine(100)
      const head = Number(await publicClient.getBlockNumber({ cacheTime: 0 }))
      const requests = between((method, params) => (byNonce(method) ? noSuchMethod : past(method, params) && Number(params[1]) < head - 120 ? forgotten : undefined))
      expect((await status(hash)).result).toMatchObject({ hash, status: 'replaced', replacedBy: other })
      expect(requests.mock.calls.length / 2).toBeLessThan(30) // asks two servers
    })

    it('says that a payment was not made if the owner paid the same amount to someone else', async () => {
      const { pay, status } = await wallet()
      const before = await balance()
      const nonce = await nextNonce()
      const hash = await pay(5n)
      const other = await inAnotherWallet(nonce, STRANGER, 5n)
      await mine()
      const { text, result } = await status(hash)
      expect((await balance()) - before).toBe(0n)
      expect(text).toMatch(PAY_AGAIN)
      expect(result).toMatchObject({ hash, status: 'replaced', replacedBy: other })
    })

    it.each(nodes)('says that a payment was made if the owner only raised the fee: %s', async (_, rule) => {
      const { pay, status } = await wallet()
      const before = await balance()
      const nonce = await nextNonce()
      const hash = await pay(5n)
      const own = await node('eth_getTransactionByHash', [hash])
      const other = await inAnotherWallet(nonce, FRIEND, 5n)
      await noise(nonce)
      await mine(20)
      between(rule(own))
      const { text, result } = await status(hash)
      expect((await balance()) - before).toBe(5n)
      expect(text).toMatch(/^Confirmed in block/)
      expect(text).toContain('the owner sent it in another wallet')
      expect(text).not.toMatch(PAY_AGAIN)
      expect(result).toMatchObject({ hash: other, status: 'success', replaces: hash })
      for (const field of ['warning', 'equalPayments']) expect(result[field]).toBeUndefined()
    })

    it('still knows a raised fee if the block is from the same second as the payment: blocks have whole seconds', async () => {
      const next = Number((await publicClient.getBlock()).timestamp) + 5
      vi.useFakeTimers({ toFake: ['Date'], now: next * 1000 + 900 })
      const { pay, status } = await wallet()
      const hash = await pay(5n)
      const other = await inAnotherWallet(await nextNonce(), FRIEND, 5n)
      await node('evm_setNextBlockTimestamp', [next])
      await mine()
      expect((await status(hash)).result).toMatchObject({ hash: other, status: 'success', replaces: hash })
    })

    it('does not say that a payment was not made if the clock of this computer is ahead of the chain', async () => {
      vi.useFakeTimers({ toFake: ['Date'], now: (Number((await publicClient.getBlock()).timestamp) + 3600) * 1000 })
      const { pay, status } = await wallet()
      const before = await balance()
      const nonce = await nextNonce()
      const hash = await pay(5n)
      const other = await inAnotherWallet(nonce, FRIEND, 5n)
      await mine()
      const { text, result } = await status(hash)
      expect((await balance()) - before).toBe(5n)
      expect(text).toMatch(/^Not known/)
      expect(text).toContain(other)
      expect(text).not.toMatch(PAY_AGAIN)
      expect(result).toMatchObject({ hash, status: 'unknown' })
    })

    describe('and the owner had sent it before this one was signed, because the node was behind and gave its nonce again', () => {
      beforeEach(() => { vi.useFakeTimers({ toFake: ['Date'] }) })
      /** The owner pays the shop, and a second later the agent asks for the same. */
      async function afterTheOwner(pay: Awaited<ReturnType<typeof wallet>>['pay'], works = true) {
        const nonce = await nextNonce()
        await takes(SHOP, true)
        const older = await inAnotherWallet(nonce, SHOP, 5n)
        await takes(SHOP, works)
        await mine()
        await takes(SHOP, true)
        vi.setSystemTime((Number((await publicClient.getBlock()).timestamp) + 1) * 1000)
        const spy = between((method) => (method === 'eth_fillTransaction' ? noSuchMethod : method === 'eth_getTransactionCount' ? { result: toHex(nonce) } : method === 'eth_sendRawTransaction' ? 'lost' : undefined))
        const hash = await pay(5n, { to: SHOP })
        spy.mockRestore()
        return { older, hash }
      }

      it('does not say whether this one was made: for the server, the owner can also have raised its fee', async () => {
        const { pay, status } = await wallet()
        const { older, hash } = await afterTheOwner(pay)
        const { text, result } = await status(hash)
        expect(text).toMatch(/^Not known: .* the block seems to be older than this request/)
        expect(text).toContain(older)
        expect(text).not.toMatch(PAY_AGAIN)
        expect(result).toMatchObject({ hash, status: 'unknown' })
      })

      it('says that neither was made if that one failed', async () => {
        const { pay, status } = await wallet()
        const { older, hash } = await afterTheOwner(pay, false)
        const { text, result } = await status(hash)
        expect(text).toMatch(/^Reverted .* nothing was paid/)
        expect(result).toMatchObject({ hash: older, status: 'reverted', replaces: hash })
        expect(result.equalPayments).toBeUndefined()
      })

      it('does not say that this one can be sent again if the node cannot show whether that one failed', async () => {
        const { pay, status } = await wallet()
        const { older, hash } = await afterTheOwner(pay)
        between((method) => (method === 'eth_getTransactionReceipt' ? { result: null } : undefined))
        const { text, result } = await status(hash)
        expect(text).toContain(older)
        expect(text).not.toMatch(PAY_AGAIN)
        expect(result).toMatchObject({ hash, status: 'unknown' })
      })

      it('says that this one may have been made if an equal payment before it failed', async () => {
        const { pay, status } = await wallet()
        const failed = await pay(5n, { to: SHOP })
        await takes(SHOP, false)
        await mine()
        const { hash } = await afterTheOwner(pay)
        const { text, result } = await status(failed)
        expect(text).toContain(`may have been made or can still go through: ${hash}. Send this one again only if`)
        expect(result).toMatchObject({ hash: failed, status: 'reverted', equalPayments: [{ hash, status: 'unknown' }] })
      })
    })

    it.each(nodes.slice(0, 2))('tells a raised fee from another amount if they are token payments in the same block: %s', async (_, rule) => {
      const { pay, status } = await wallet()
      const nonce = await nextNonce()
      const [first, second] = [await pay(0n, tokens(5n)), await pay(0n, tokens(6n))]
      const same = await inAnotherWallet(nonce, TOKEN, 0n, tokens(5n).data)
      const other = await inAnotherWallet(nonce + 1, TOKEN, 0n, tokens(7n).data)
      await mine(20)
      between(rule(undefined))
      expect((await status(first)).result).toMatchObject({ hash: same, status: 'success', replaces: first })
      expect((await status(second)).result).toMatchObject({ hash: second, status: 'replaced', replacedBy: other })
    })

    it('says that a payment was not made if the next one from here took its nonce, also if the node has forgotten the past', async () => {
      const { pay, status } = await wallet()
      const before = await balance()
      const hash = await pay(5n, { lost: true })
      const next = await pay(7n)
      await mine(20)
      between((method, params) => (byNonce(method) ? noSuchMethod : past(method, params) ? forgotten : undefined))
      const { text, result } = await status(hash)
      expect((await balance()) - before).toBe(7n)
      expect(text).toMatch(/^Not executed/)
      expect(text).toMatch(PAY_AGAIN)
      expect(result).toMatchObject({ hash, status: 'replaced', replacedBy: next })
      const { result: paid } = await status(next)
      expect(paid).toMatchObject({ hash: next, status: 'success' })
      expect(paid.requests).toBeUndefined()
    })

    it('does not suggest a third payment if the next one from here was an equal one', async () => {
      const { pay, status } = await wallet()
      const before = await balance()
      const hash = await pay(5n, { lost: true })
      await changeFee()
      const next = await pay(5n)
      await mine()
      const { text, result } = await status(hash)
      expect((await balance()) - before).toBe(5n)
      expect(next).not.toBe(hash)
      expect(text).toMatch(/^Not executed/)
      expect(text).toContain(`was made: ${next}.`)
      expect(text).not.toMatch(PAY_AGAIN)
      expect(result).toMatchObject({ hash, status: 'replaced', replacedBy: next, equalPayments: [{ hash: next, status: 'success' }] })
      const { result: other } = await status(next)
      expect(other).toMatchObject({ hash: next, status: 'success' })
      expect(other.equalPayments).toBeUndefined()
    })

    it.each([['first', 0], ['second', 1]])('says that neither was made if two equal ones had the same nonce and the %s one failed', async (_, i) => {
      const { pay, status } = await wallet()
      const before = await balance(SHOP)
      const raws: Hex[] = []
      const spy = between((method, params) => { if (method !== 'eth_sendRawTransaction') return; raws.push(params[0]); return 'lost' })
      const first = await pay(5n, { to: SHOP })
      await changeFee()
      const second = await pay(5n, { to: SHOP })
      spy.mockRestore()
      await node('eth_sendRawTransaction', [raws[i]])
      await shopTakes(false)
      await mine()
      const [failed, other] = i ? [second, first] : [first, second]
      const { text, result } = await status(other)
      expect((await balance(SHOP)) - before).toBe(0n)
      expect(text).toMatch(/^Not executed/)
      expect(text).toMatch(PAY_AGAIN)
      expect(result).toMatchObject({ hash: other, status: 'replaced', replacedBy: failed })
      expect(result.equalPayments).toBeUndefined()
      const { result: end } = await status(failed)
      expect(end).toMatchObject({ hash: failed, status: 'reverted' })
      expect(end.equalPayments).toBeUndefined()
    })

    it('says that a payment was not made if the owner raised the fee and it then failed', async () => {
      const { pay, status } = await wallet()
      const before = await balance(SHOP)
      const hash = await pay(5n, { to: SHOP })
      const other = await inAnotherWallet(await nextNonce(), SHOP, 5n)
      await shopTakes(false)
      await mine()
      const { text, result } = await status(hash)
      expect((await balance(SHOP)) - before).toBe(0n)
      expect(text).toMatch(/^Reverted in block/)
      expect(text).toContain('nothing was paid')
      expect(result).toMatchObject({ hash: other, status: 'reverted', replaces: hash })
    })

    it('does not mix up payments on different chains', async () => {
      const { path, pay, status } = await wallet()
      const hash = await pay(5n, { lost: true })
      const next = await pay(7n)
      await mine(3)
      const lines = (await readFile(path, 'utf8')).trim().split('\n').map((l) => JSON.parse(l) as AuditEntry)
      ;(lines[1].intents[0] as any).chain = 'eip155:1'
      await writeFile(path, lines.map((l) => JSON.stringify(l) + '\n').join(''))
      between((method, params) => (byNonce(method) ? noSuchMethod : past(method, params) ? forgotten : undefined))
      expect((await status(hash)).result).toMatchObject({ hash, status: 'unknown' })
      // The owner may have taken the RPC of that chain out of the settings.
      const { isError, text, result } = await status(next)
      expect(isError).toBeFalsy()
      expect(text).toMatch(DO_NOT)
      expect(text).toContain('no RPC configured for chain 1;')
      expect(text).toMatch(/\nSigned .*: Send 7 to 0x/)
      expect(result).toMatchObject({ hash: next, status: 'unknown' })
    })

    it('does not count equal payments on another chain', async () => {
      const { path, pay, status } = await wallet()
      const nonce = await nextNonce()
      const [paid, cancelled] = [await pay(5n), await pay(6n)]
      await cancel(nonce + 1)
      await mine()
      const log = new FileAuditLog(path)
      for (const [i, entry] of (await log.read()).entries()) {
        const intents = [{ ...entry.intents[0], chain: 'eip155:1' }]
        await log.append({ ...entry, intents, result: `0x${'01'.repeat(32)}` })
        await log.append({ ...entry, intents, result: `0x${'02'.repeat(32)}`, nonce: nonce + i + 5 })
      }
      const { text, result } = await status(paid)
      expect(text).not.toContain('only once')
      expect(result).toMatchObject({ hash: paid, status: 'success' })
      expect(result.requests).toBeUndefined()
      const other = await status(cancelled)
      expect(other.text).toMatch(PAY_AGAIN)
      expect(other.result).toMatchObject({ hash: cancelled, status: 'replaced' })
      expect(other.result.equalPayments).toBeUndefined()
    })

    it.each<[string, RegExp, Parameters<typeof between>[0]]>([
      ['has forgotten the past', /block explorer\. Reason: missing trie node/, (method, params) => (byNonce(method) ? noSuchMethod : past(method, params) ? forgotten : undefined)],
      ['is on another chain', /on chain 1,/, (method) => (method === 'eth_chainId' ? { result: '0x1' } : undefined)],
    ])('does not say that a payment was not made without finding the other transaction: the node %s', async (_, says, rule) => {
      const { pay, status } = await wallet()
      const nonce = await nextNonce()
      const hash = await pay(5n)
      await cancel(nonce)
      await mine(20)
      between(rule)
      const { isError, text, result } = await status(hash)
      expect(isError).toBeFalsy()
      expect(text).toMatch(DO_NOT)
      expect(text).not.toMatch(PAY_AGAIN)
      expect(text).toMatch(says)
      expect(result).toMatchObject({ hash, status: 'unknown', nonce })
    })

    it.each<[string, Parameters<typeof between>[0]]>([
      ['the receipt', (method) => (method === 'eth_getTransactionReceipt' ? { result: null } : undefined)],
      ['the receipt and the payment itself', (method) => (['eth_getTransactionReceipt', 'eth_getTransactionByHash'].includes(method) ? { result: null } : undefined)],
      ['the receipt and its nonce', (method) => (method === 'eth_getTransactionReceipt' ? { result: null } : method === 'eth_getTransactionCount' ? { result: '0x0' } : undefined)],
      ['everything but its nonce and the block', (method) => (byNonce(method) ? noSuchMethod : ['eth_getTransactionReceipt', 'eth_getTransactionByHash'].includes(method) ? { result: null } : undefined)],
    ])('does not take a payment for replaced while the node is behind with %s', async (_, rule) => {
      const { pay, status } = await wallet()
      const hash = await pay(5n)
      await mine(3)
      const { blockNumber } = await publicClient.getTransactionReceipt({ hash })
      const spy = between(rule)
      const { text, result } = await status(hash)
      expect(text).toMatch(DO_NOT)
      expect(text).toContain(`It is in block ${blockNumber}`)
      expect(result).toMatchObject({ hash, status: 'unknown' })
      spy.mockRestore()
      expect((await status(hash)).result).toMatchObject({ hash, status: 'success' })
    })

    it('says what it can if the node keeps old transactions, but not their receipts', async () => {
      const { pay, status } = await wallet()
      const nonce = await nextNonce()
      const [paid, raised, lost, next, cancelled] = [await pay(5n), await pay(6n), await pay(7n, { lost: true }), await pay(8n), await pay(9n)]
      const [other, last] = [await inAnotherWallet(nonce + 1, FRIEND, 6n), await cancel(nonce + 3)]
      await mine(20)
      between((method, params) => (method === 'eth_getTransactionReceipt' ? { result: null } : past(method, params) ? forgotten : undefined))
      const [first, second] = [await status(paid), await status(raised)]
      expect(first.text).toMatch(/It is in block \d+, but the node cannot show whether it failed/)
      expect(first.text).toMatch(DO_NOT)
      expect(first.result).toMatchObject({ hash: paid, status: 'unknown' })
      expect(second.text).toMatch(new RegExp(`It is in block \\d+, as ${other} with another fee, but the node cannot show whether it failed`))
      expect(second.result).toMatchObject({ hash: raised, status: 'unknown' })
      expect((await status(lost)).result).toMatchObject({ hash: lost, status: 'replaced', replacedBy: next })
      expect((await status(cancelled)).result).toMatchObject({ hash: cancelled, status: 'replaced', replacedBy: last })
    })

    it('says that a payment was made if it gets into a block during the look-up', async () => {
      const { path, pay } = await wallet()
      const hash = await pay(5n)
      await mine()
      const { call } = await connect({ audit: new FileAuditLog(path) })
      let first = true
      between((method) => { if (method !== 'eth_getTransactionReceipt' || !first) return; first = false; return { result: null } })
      const { content, structuredContent } = await call('transaction_status', { hash })
      expect(first).toBe(false)
      expect(content[0].text).toMatch(/^Confirmed in block/)
      expect(structuredContent).toMatchObject({ hash, status: 'success' })
      expect(structuredContent.replaces).toBeUndefined()
    })
  })

  describe('when a payment was not made, but an equal one was, or still can be', () => {
    const others = (result: any) => result.equalPayments?.map((other: any) => [other.hash, other.status])
    /** A payment to the shop, or a call, and the block that it gets into. */
    async function settle(pay: Awaited<ReturnType<typeof wallet>>['pay'], value: bigint, works: boolean, what: { to: Address; data?: Hex } = { to: SHOP }) {
      await takes(what.to, true)
      const hash = await pay(value, what)
      await takes(what.to, works)
      await mine()
      return hash
    }

    it('names the first request, which went through although the client had given up on it', async () => {
      const { path, pay, status } = await wallet()
      const before = await balance()
      const nonce = await nextNonce()
      const first = await pay(5n)
      const second = await pay(5n) // the agent asked again, and knows only this hash
      await cancel(nonce + 1)
      await mine()
      expect((await balance()) - before).toBe(5n)
      const { text, result } = await status(second)
      const [{ at }] = await new FileAuditLog(path).read()
      expect(text).toMatch(/^Not executed/)
      expect(text).toContain(`An equal payment that was signed earlier, at ${at}, was made: ${first}. Send this one again only if`)
      expect(text).not.toMatch(PAY_AGAIN)
      expect(result).toMatchObject({ hash: second, status: 'replaced', equalPayments: [{ hash: first, status: 'success', signedAt: at }] })
    })

    it('names the one that was made, and not those that failed too', async () => {
      const { pay, status } = await wallet()
      const [failed, made, failedToo] = [await settle(pay, 5n, false), await settle(pay, 5n, true), await settle(pay, 5n, false)]
      for (const hash of [failed, failedToo]) {
        const { text, result } = await status(hash)
        expect(text).toMatch(/^Reverted/)
        expect(text).toContain(`was made: ${made}. Send this one again only if`)
        expect(result).toMatchObject({ hash, status: 'reverted' })
        expect(others(result)).toEqual([[made, 'success']])
      }
      expect((await status(made)).result.equalPayments).toBeUndefined()
    })

    it('names the one that was made with its nonce, and not a later one that failed', async () => {
      const { pay, status } = await wallet()
      const hash = await pay(5n, { lost: true, to: SHOP })
      await changeFee()
      const made = await settle(pay, 5n, true)
      await settle(pay, 5n, false)
      const { result } = await status(hash)
      expect(result).toMatchObject({ hash, status: 'replaced', replacedBy: made })
      expect(others(result)).toEqual([[made, 'success']])
    })

    it('names a payment once if requests before and after it led to it', async () => {
      const { pay, status } = await wallet()
      const nonce = await nextNonce()
      const [first, hash] = [await pay(5n), await pay(5n)]
      await node('anvil_dropAllTransactions') // the node forgets both, so the next request gets the first nonce again
      await changeFee()
      expect(await pay(5n)).not.toBe(first)
      const raised = await inAnotherWallet(nonce, FRIEND, 5n)
      await cancel(nonce + 1)
      await mine()
      const { text, result } = await status(hash)
      expect(text).toMatch(/^Not executed/)
      expect(text.match(/was made/g)).toHaveLength(1)
      expect(result.equalPayments).toMatchObject([{ hash: raised, replaces: first, status: 'success' }])
      expect(result.equalPayments).toHaveLength(1)
    })

    it.each([['', false], [', also in the log of an older version', true]])('never names the payment itself%s', async (_, old) => {
      const { path, pay, asOldVersion } = await wallet()
      const hash = await pay(5n, { lost: true, to: SHOP })
      expect(await pay(5n, { to: SHOP })).toBe(hash)
      await shopTakes(false)
      await mine()
      if (old) await asOldVersion()
      const { call } = await connect({ audit: new FileAuditLog(path) })
      let answered = false
      between(() => { if (answered) return 'lost'; answered = true; return undefined }) // the node breaks after the first answer
      const { content, structuredContent } = await call('transaction_status', { hash })
      expect(content[0].text).toMatch(/^Reverted/)
      expect(structuredContent).toMatchObject({ hash, status: 'reverted' })
      expect(structuredContent.equalPayments).toBeUndefined()
    }, 20_000)

    it('names one that was made, also if another one with its nonce could not be looked up', async () => {
      const { pay, status } = await wallet()
      const nonce = await nextNonce()
      const [first, hash] = [await pay(5n), await pay(5n)]
      await node('anvil_dropAllTransactions')
      expect(await pay(5n)).toBe(first)
      await node('anvil_dropAllTransactions')
      await changeFee()
      const made = await pay(5n)
      await cancel(nonce + 1)
      await mine()
      between((_method, params) => (params[0] === first ? 'lost' : undefined))
      expect(others((await status(hash)).result)).toEqual([[first, 'unknown'], [made, 'success']])
    }, 20_000)

    it('needs few requests for many attempts that all had the same nonce', async () => {
      const { pay, status } = await wallet()
      const nonce = await nextNonce()
      const attempts: Hex[] = []
      for (let i = 0; i < 12; i++) {
        attempts.push(await pay(5n, { lost: true }))
        await changeFee()
      }
      expect(new Set(attempts).size).toBe(12)
      const next = await pay(6n)
      const later = await pay(5n)
      await cancel(nonce + 1)
      await mine()
      for (const [hash, rule] of [[attempts[0], () => undefined], [later, () => undefined], [attempts[0], (method: string) => (byNonce(method) ? noSuchMethod : undefined)]] as const) {
        const requests = between(rule)
        const { text, result } = await status(hash) // asks two servers
        expect(requests.mock.calls.length / 2).toBeLessThan(20)
        requests.mockRestore()
        expect(text).toMatch(PAY_AGAIN)
        expect(result).toMatchObject({ hash, status: 'replaced' })
      }
      expect((await status(attempts[5])).result.replacedBy).toBe(next)
    })

    it('names the nearest one before it and the nearest one after it, in a block or not', async () => {
      const { pay, status } = await wallet()
      const nonce = await nextNonce()
      await pay(5n)
      const [before, hash] = [await pay(5n), await pay(5n)]
      await pay(5n)
      await cancel(nonce + 2)
      await cancel(nonce + 3)
      await mine()
      await pay(6n) // for something else
      const after = await pay(5n)
      await pay(5n)
      const { text, result } = await status(hash)
      expect(text).toMatch(/^Not executed/)
      expect(text).not.toMatch(PAY_AGAIN)
      expect(text).toMatch(new RegExp(`signed earlier, at \\S+, was made: ${before}\\. .* signed later, at \\S+, may have been made or can still go through: ${after}\\. Send this one again only if`))
      expect(others(result)).toEqual([[before, 'success'], [after, 'pending']])
      await mine()
      expect(others((await status(hash)).result)).toEqual([[before, 'success'], [after, 'success']])
      const paid = await status(before) // for one that was made, the others do not matter
      expect(paid.text).not.toMatch(/again/)
      expect(paid.result.equalPayments).toBeUndefined()
    })

    it('names one that the node does not have, as long as it can still go through', async () => {
      const { pay, status } = await wallet()
      const failed = await settle(pay, 5n, false)
      await shopTakes(true)
      const lost = await pay(5n, { lost: true, to: SHOP })
      const { text, result } = await status(failed)
      expect(text).toContain(`may have been made or can still go through: ${lost}. Send this one again only if`)
      expect(others(result)).toEqual([[lost, 'unknown']])
      await cancel(await nextNonce())
      await mine()
      expect((await status(failed)).result.equalPayments).toBeUndefined()
    })

    it.each<[string, number[], null?]>([
      ['this one', [0]], ['the others', [1, 2]], ['all of them', [0, 1, 2]], ['all of them, and a database has null for what is missing', [0, 1, 2], null],
    ])('also finds it if an older version signed %s', async (_, old, missing) => {
      const { pay, status, asOldVersion } = await wallet()
      const failed = await settle(pay, 5n, false)
      await settle(pay, 6n, true) // for something else
      const made = await settle(pay, 5n, true)
      await asOldVersion(old, missing)
      const { result } = await status(failed)
      expect(result).toMatchObject({ hash: failed, status: 'reverted' })
      expect(others(result)).toEqual([[made, 'success']])
    })

    it('compares what was signed, and not how a version of txfence describes it', async () => {
      const { path, pay, status } = await wallet()
      const [failed, made] = [await settle(pay, 0n, false, swap(1n)), await settle(pay, 0n, true, swap(1n))]
      const entries = await new FileAuditLog(path).read()
      Object.assign(entries[1].intents[0], { calls: 'swap(uint256)' })
      await writeFile(path, entries.map((entry) => JSON.stringify(entry) + '\n').join(''))
      expect(others((await status(failed)).result)).toEqual([[made, 'success']])
    })

    it('does not count one payment for two requests, also if an older version signed them with the same nonce', async () => {
      const { pay, status, asOldVersion } = await wallet()
      const first = await pay(5n)
      const kept = await node('eth_getTransactionByHash', [first])
      await node('anvil_dropAllTransactions')
      await changeFee()
      const second = await pay(5n)
      await mine()
      await asOldVersion()
      between((method, params) => (method === 'eth_getTransactionByHash' && params[0] === first ? { result: kept } : undefined)) // the node has not removed it yet
      const { result } = await status(first)
      expect(result).toMatchObject({ hash: first, status: 'replaced', replacedBy: second })
      expect(others(result)).toEqual([[second, 'success']])
    })

    it.each<[string, number[]]>([['', []], [', also if an older version signed that one', [2]], [', also if an older version signed this one', [1]]])('does not take another call of the same function for an equal one%s', async (_, old) => {
      const { pay, status, asOldVersion } = await wallet()
      const nonce = await nextNonce()
      const [same, hash] = [await pay(0n, swap(1n)), await pay(0n, swap(1n)), await pay(0n, swap(2n))]
      const kept = await node('eth_getTransactionByHash', [hash])
      await cancel(nonce)
      await cancel(nonce + 1)
      await mine()
      await asOldVersion(old)
      between((method, params) => (method === 'eth_getTransactionByHash' && params[0] === hash ? { result: kept } : undefined))
      expect((await status(hash)).text).toMatch(PAY_AGAIN)
      const again = await pay(0n, swap(1n))
      expect(others((await status(hash)).result)).toEqual([[again, 'pending']])
      expect(others((await status(same)).result)).toEqual([[again, 'pending']])
    })

    it.each([['', []], [', also in the log of an older version', [0, 1]]])('tells two transfers apart by what is added to their data, for example the number of an order%s', async (_, old) => {
      const { pay, status, asOldVersion } = await wallet()
      const order = (n: Hex) => ({ to: TOKEN, data: concatHex([tokens(5n).data, n]) })
      const [failed, other] = [await settle(pay, 0n, false, order('0x01')), await settle(pay, 0n, true, order('0x02'))]
      await asOldVersion(old)
      expect((await status(other)).result).toMatchObject({ hash: other, status: 'success' })
      const { text, result } = await status(failed)
      expect(text).toContain('Send 0.000005 usd of token')
      expect(result).toMatchObject({ hash: failed, status: 'reverted' })
      expect(result.equalPayments).toBeUndefined()
    })

    it.each([
      ['may be an equal one, if it was a call,', swap(1n), swap(2n), /Another payment (.*) It may be an equal one, .* Send this one again only if/],
      ['may be an equal one, if it was a token transfer,', tokens(5n), tokens(5n), /Another payment (.*) It may be an equal one, .* Send this one again only if/],
      ['is an equal one, if it had no calldata,', { to: FRIEND }, { to: FRIEND }, /An equal payment (.*) Send this one again only if/],
    ])('says that one %s that an older version signed, and that the node does not have', async (_, before, now, says) => {
      const { pay, status, asOldVersion } = await wallet()
      const nonce = await nextNonce()
      const lost = await pay(0n, { ...before, lost: true })
      await changeFee()
      const hash = await pay(0n, now)
      await asOldVersion([0])
      await cancel(nonce)
      await mine()
      const { text, result } = await status(hash)
      expect(text).toMatch(/^Not executed/)
      expect(text.match(says)?.[1]).toMatch(new RegExp(`^that was signed earlier, at \\S+, may have been made or can still go through: ${lost}\\.$`))
      expect(text).not.toContain('more that')
      expect(others(result)).toEqual([[lost, 'unknown']])
    })

    it('goes on after one that may be an equal one, until it finds one that is', async () => {
      const { pay, status, asOldVersion } = await wallet()
      const made = await settle(pay, 0n, true, swap(1n))
      const lost = [await pay(0n, { ...swap(2n), lost: true }), await pay(0n, { ...swap(3n), lost: true })]
      const hash = await settle(pay, 0n, false, swap(1n))
      await asOldVersion([0, 1, 2])
      const { text, result } = await status(hash)
      expect(result).toMatchObject({ hash, status: 'reverted' })
      expect(result.equalPayments).toMatchObject([{ hash: lost[1], status: 'unknown', maybeEqual: true }, { hash: made, status: 'success' }])
      expect(result.equalPayments[1].maybeEqual).toBeUndefined()
      expect(text).toContain(' 1 more that was signed earlier may be equal too')
      expect(text).toMatch(new RegExp(`Another payment .*: ${lost[1]}\\. It may be an equal one, .* An equal payment .* was made: ${made}\\. .* Send this one again only if`))
    })

    it('says with which transaction an equal one was made if the owner raised its fee', async () => {
      const { pay, status } = await wallet()
      const nonce = await nextNonce()
      const [first, hash] = [await pay(5n), await pay(5n)]
      const other = await inAnotherWallet(nonce, FRIEND, 5n)
      await cancel(nonce + 1)
      await mine()
      const { text, result } = await status(hash)
      expect(text).toContain(`was made: ${first}, as ${other} with another fee. Send this one again only if`)
      expect(result.equalPayments).toMatchObject([{ hash: other, replaces: first, status: 'success' }])
    })

    /** Another session with the same log does something as soon as the node has answered the first request of a kind. */
    function meanwhile(kind: string, act: () => Promise<unknown>) {
      const real = globalThis.fetch
      let done = false
      vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init) => {
        const answer = await real(url, init)
        if (!done && JSON.parse(String(init?.body)).method === kind) { done = true; await act() }
        return answer
      })
    }

    it('names one that another session signs during the look-up', async () => {
      const { path, pay } = await wallet()
      const nonce = await nextNonce()
      const hash = await pay(5n)
      await cancel(nonce)
      await mine()
      const { call } = await connect({ audit: new FileAuditLog(path) })
      let another: Hex | undefined
      meanwhile('eth_getTransactionBySenderAndNonce', async () => { await pay(6n); another = await pay(5n) })
      const { content, structuredContent } = await call('transaction_status', { hash })
      expect(structuredContent).toMatchObject({ hash, status: 'replaced' })
      expect(others(structuredContent)).toEqual([[another, 'pending']])
      expect(content[0].text).not.toMatch(PAY_AGAIN)
    })

    it('does not take a payment that another session makes during the look-up for this one with a raised fee', async () => {
      const { path, pay } = await wallet()
      const hash = await pay(5n, { lost: true })
      await changeFee()
      const { call } = await connect({ audit: new FileAuditLog(path) })
      let another: Hex | undefined
      meanwhile('eth_getTransactionReceipt', async () => { another = await pay(5n); await mine() })
      const { structuredContent } = await call('transaction_status', { hash })
      expect(structuredContent).toMatchObject({ hash, status: 'replaced', replacedBy: another })
      expect(others(structuredContent)).toEqual([[another, 'success']])
    })

    it('names the one that took its place, also if the audit log cannot be read again after that', async () => {
      const audit = new Database()
      const { call } = await connect({ audit })
      const pay = async () => (await call('send_transaction', { chainId: 31337, to: FRIEND, value: '5' })).structuredContent.hash as Hex
      const spy = between((method) => (method === 'eth_sendRawTransaction' ? 'lost' : undefined))
      const hash = await pay()
      spy.mockRestore()
      await changeFee()
      const next = await pay()
      await mine()
      vi.spyOn(audit, 'read').mockImplementationOnce(async () => audit.entries.slice(0, 1)).mockImplementationOnce(async () => audit.entries).mockRejectedValue(new Error('no connection to the database'))
      const { structuredContent } = await call('transaction_status', { hash })
      expect(structuredContent).toMatchObject({ hash, status: 'replaced', replacedBy: next })
      expect(others(structuredContent)).toEqual([[next, 'success']])
    })

    it('names one that another session signed before, but that a database shows only later', async () => {
      const audit = new Database()
      const { call } = await connect({ audit })
      const pay = async () => (await call('send_transaction', { chainId: 31337, to: FRIEND, value: '5' })).structuredContent.hash as Hex
      const nonce = await nextNonce()
      const [first, hash] = [await pay(), await pay()]
      await cancel(nonce + 1)
      await mine()
      vi.spyOn(audit, 'read').mockImplementationOnce(async () => audit.entries.slice(1))
      expect(others((await call('transaction_status', { hash })).structuredContent)).toEqual([[first, 'success']])
    })

    it.each<[string, () => Promise<any>]>([
      ['fails', async () => { throw new Error('no connection to the database') }],
      ['takes too long', () => new Promise(() => {})],
    ])('does not say that a payment can be sent again if reading the audit log a second time %s', async (_, readAgain) => {
      const audit = new Database()
      const { call } = await connect({ audit })
      const { hash } = (await call('send_transaction', { chainId: 31337, to: FRIEND, value: '5' })).structuredContent
      await cancel(await nextNonce())
      await mine()
      const reading = vi.spyOn(audit, 'read').mockImplementationOnce(async () => audit.entries).mockImplementation(readAgain)
      fakeTime()
      const answer = call('transaction_status', { hash })
      await expect.poll(() => reading.mock.calls.length).toBe(2)
      const [{ isError, content, structuredContent }] = await Promise.all([answer, pass(60)])
      expect(isError).toBeFalsy()
      expect(structuredContent).toMatchObject({ hash, status: 'replaced' })
      expect(content[0].text).toContain('could not be read again')
      expect(content[0].text).not.toMatch(PAY_AGAIN)
    })

    it('names one if the node cannot tell what became of it', async () => {
      const { pay, status } = await wallet()
      const [failed, made] = [await settle(pay, 5n, false), await settle(pay, 5n, true)]
      between((_method, params) => (params[0] === made ? 'lost' : undefined))
      const { text, result } = await status(failed)
      expect(text).toMatch(/^Reverted/)
      expect(text).toContain(`may have been made or can still go through: ${made}. Send this one again only if`)
      expect(others(result)).toEqual([[made, 'unknown']])
    }, 20_000)

    it.each([['of them', false], ['calls that an older version signed', true]])('still says what became of the payment itself if there is no time to look up all %s', async (_, old) => {
      const { path, pay, asOldVersion } = await wallet()
      const answers = new Map<string, unknown>(), hashes: Hex[] = []
      for (let i = 0; i < 8; i++) {
        const hash = await settle(pay, 0n, i === 7, swap(1n))
        for (const method of ['eth_getTransactionReceipt', 'eth_getTransactionByHash']) answers.set(method + hash, await node(method, [hash]))
        hashes.push(hash)
      }
      if (old) await asOldVersion()
      const [hash] = hashes
      const { call } = await connect({ audit: new FileAuditLog(path) })
      const asked = vi.spyOn(globalThis, 'fetch').mockImplementation(async (_url, init) => {
        const { id, method, params } = JSON.parse(String(init!.body))
        await new Promise((r) => setTimeout(r, 9_000))
        return Response.json({ jsonrpc: '2.0', id, result: answers.get(method + params[0]) })
      })
      fakeTime()
      const answer = call('transaction_status', { hash })
      await expect.poll(() => asked.mock.calls.length).toBeGreaterThan(0)
      const [{ content, structuredContent }] = await Promise.all([answer, pass(60)])
      expect(content[0].text).toMatch(/^Reverted in block/)
      expect(structuredContent).toMatchObject({ hash, status: 'reverted', equalPayments: [{ status: 'unknown' }] })
      expect(asked.mock.calls.length).toBeLessThan(8) // one after the other, for 55 s
    }, 20_000)
  })

  it('says that a payment was made only once if several equal requests led to it', async () => {
    const { pay, status } = await wallet()
    const before = await balance()
    const first = await pay(5n, { lost: true })
    expect(await pay(5n)).toBe(first) // the node has not heard of the first one, so it gives the same nonce
    await mine()
    const { text, result } = await status(first)
    expect((await balance()) - before).toBe(5n)
    expect(text).toMatch(/^Confirmed in block/)
    expect(text).toContain('only once')
    expect(result).toMatchObject({ hash: first, status: 'success', requests: 2 })
  })

  it('says so too if the owner raised the fee of one of two equal payments that got the same nonce', async () => {
    const { pay, status } = await wallet()
    const nonce = await nextNonce()
    const first = await pay(5n, { lost: true })
    await changeFee()
    const second = await pay(5n, { lost: true })
    expect(second).not.toBe(first)
    const other = await inAnotherWallet(nonce, FRIEND, 5n)
    await mine()
    for (const hash of [first, second]) {
      const { text, result } = await status(hash)
      expect(text).toContain('only once')
      expect(result).toMatchObject({ hash: other, status: 'success', replaces: hash, requests: 2 })
    }
  })

  it('does not say so if it failed', async () => {
    const { pay, status } = await wallet()
    const hash = await pay(5n, { lost: true, to: SHOP })
    expect(await pay(5n, { to: SHOP })).toBe(hash)
    await shopTakes(false)
    await mine()
    const { text, result } = await status(hash)
    expect(text).toMatch(/^Reverted in block/)
    expect(text).not.toContain('only once')
    expect(result.requests).toBeUndefined()
    expect(result.equalPayments).toBeUndefined()
  })

  it('reads logs of older versions, which have no nonce, but does not conclude too much from them', async () => {
    const { pay, status, asOldVersion } = await wallet()
    const [mined, lost] = [await pay(5n), await pay(6n, { lost: true })]
    await mine()
    await cancel(await nextNonce())
    await mine()
    const waiting = await pay(7n)
    const taken = await pay(0n, tokens(8n))
    await asOldVersion()
    expect((await status(mined)).result).toMatchObject({ status: 'success' })
    expect((await status(waiting)).result).toMatchObject({ status: 'pending' })
    const { text, result } = await status(lost)
    expect(text).toMatch(DO_NOT)
    expect(text).not.toMatch(PAY_AGAIN)
    expect(result).toMatchObject({ hash: lost, status: 'unknown' })
    // As long as the node has a payment, its nonce is known all the same. Here it has not removed it yet.
    const kept = await node('eth_getTransactionByHash', [taken])
    const sped = await inAnotherWallet(Number(kept.nonce), TOKEN, 0n, tokens(8n).data)
    await mine()
    between((method, params) => (method === 'eth_getTransactionByHash' && params[0] === taken ? { result: kept } : undefined))
    expect((await status(taken)).result).toMatchObject({ hash: sped, status: 'success', replaces: taken })
  })

  it.each<[string, (nonce: number) => string, string]>([
    ['the nonce as text', String, 'replaced'],
    ['an empty text for what is missing', () => '', 'unknown'], // and that is not nonce 0, which has been used
  ])('understands a database that gives %s', async (_, written, status) => {
    const audit = new Database()
    const { call } = await connect({ audit })
    const nonce = await nextNonce()
    const { hash } = (await call('send_transaction', { chainId: 31337, to: FRIEND, value: '5' })).structuredContent
    const other = await cancel(nonce)
    await mine()
    Object.assign(audit.entries[0], { nonce: written(nonce) })
    const { structuredContent } = await call('transaction_status', { hash })
    expect(structuredContent).toMatchObject({ hash, status })
    if (status === 'replaced') expect(structuredContent).toMatchObject({ replacedBy: other, nonce })
  })

  it.each([['has no nonce', undefined], ['is in a database, which has null for the nonce', null]])('does not say that three equal payments were only one if the log of an older version %s', async (_, nothing) => {
    const audit = new Database()
    const { call } = await connect({ audit })
    const hashes: Hex[] = []
    for (let i = 0; i < 3; i++) hashes.push((await call('send_transaction', { chainId: 31337, to: FRIEND, value: '5' })).structuredContent.hash)
    await mine()
    for (const entry of audit.entries) Object.assign(entry, { nonce: nothing, callHash: nothing })
    for (const hash of hashes) {
      const { content, structuredContent } = await call('transaction_status', { hash })
      expect(content[0].text).not.toContain('only once')
      expect(structuredContent).toMatchObject({ hash, status: 'success' })
      expect(structuredContent.requests).toBeUndefined()
    }
  })

  it('does not take two payments with the same nonce for equal ones if a database has no column for what they do', async () => {
    const audit = new Database()
    const { call } = await connect({ audit })
    const pay = async (value: string) => (await call('send_transaction', { chainId: 31337, to: FRIEND, value })).structuredContent.hash as Hex
    const spy = between((method) => (method === 'eth_sendRawTransaction' ? 'lost' : undefined))
    await pay('5')
    spy.mockRestore()
    const hash = await pay('6')
    await mine()
    for (const entry of audit.entries) delete entry.callHash
    const { structuredContent } = await call('transaction_status', { hash })
    expect(structuredContent).toMatchObject({ hash, status: 'success' })
    expect(structuredContent.requests).toBeUndefined()
  })

  it('only knows payments of this wallet, and does not say that others failed', async () => {
    const { path, call } = { ...(await wallet()), ...(await connect()) }
    const others = await createWalletClient({ account: otherSigner, chain, transport: http() }).sendTransaction({ to: FRIEND, value: 5n })
    await mine()
    // Another wallet can keep its log in the same place.
    const { call: callOther } = await connect({ signer: otherSigner, audit: new FileAuditLog(path) })
    const { hash: neighbours } = (await callOther('send_transaction', { chainId: 31337, to: FRIEND, value: '5' })).structuredContent
    // Neither a signature nor a refused request is a transaction.
    const log = new FileAuditLog(path), entry = { at: '', account: signer.address.toLowerCase(), intents: [{ kind: 'typed-data', chain: 'eip155:31337', primaryType: 'Mail' }], verdict: 'allow' as const, findings: [] }
    const signature: Hex = `0x${'01'.repeat(32)}`, refused: Hex = `0x${'02'.repeat(32)}`
    await log.append({ ...entry, method: 'signTypedData', outcome: 'signed', result: signature })
    await log.append({ ...entry, method: 'signTransaction', outcome: 'error', result: refused })
    const { call: callOwn } = await connect({ audit: new FileAuditLog(path) })
    for (const hash of [others, neighbours, signature, refused, `0x${'ab'.repeat(32)}`]) {
      for (const ask of [call, callOwn]) {
        const { isError, content, structuredContent } = await ask('transaction_status', { hash })
        expect(isError).toBe(true)
        expect(content[0].text).toContain('no record')
        expect(content[0].text).toContain('does not mean that it failed')
        expect(structuredContent).toBeUndefined()
      }
    }
    expect((await callOther('transaction_status', { hash: neighbours })).structuredContent).toMatchObject({ status: 'pending' })
    expect((await call('transaction_status', { hash: '0x1234' })).isError).toBe(true)
  })

  it('does not care how the hash is written', async () => {
    const { pay, status } = await wallet()
    const hash = await pay(5n)
    expect((await status(`0x${hash.slice(2).toUpperCase()}`)).result).toMatchObject({ hash, status: 'pending' })
  })

  const forgetful: [string, () => Partial<McpOptions>][] = [
    ['there is no audit log', () => ({})],
    ['the audit log is only in memory', () => ({ audit: new MemoryAuditLog() })],
    ['the audit log cannot be read back', () => ({ audit: { append: async (record) => ({ ...record, seq: 1, prev: '', hash: '' }) } })],
  ]
  it.each(forgetful)('also works until a restart if %s', async (_, opts) => {
    const { call } = await connect(opts())
    const pay = async () => (await call('send_transaction', { chainId: 31337, to: SHOP, value: '5' })).structuredContent.hash as Hex
    const hash = await pay()
    await mine()
    expect((await call('transaction_status', { hash })).structuredContent).toMatchObject({ hash, status: 'success' })

    // After the restart, it does not know that this payment was made before.
    const started = new Date().toISOString()
    const { call: callNew } = await connect(opts())
    const { isError, content: [{ text }] } = await callNew('transaction_status', { hash })
    expect(isError).toBe(true)
    expect(text).toMatch(/no record .* does not know what was signed before .* does not mean that it failed/)
    const send = async () => (await callNew('send_transaction', { chainId: 31337, to: SHOP, value: '5' })).structuredContent.hash as Hex
    const cancelled = await send()
    await cancel(await nextNonce())
    await mine()
    const failed = await send()
    await shopTakes(false)
    await mine()
    for (const [again, status] of [[cancelled, 'replaced'], [failed, 'reverted']]) {
      const { content, structuredContent } = await callNew('transaction_status', { hash: again })
      expect(structuredContent).toMatchObject({ hash: again, status, warning: expect.stringContaining('does not know what was signed before') })
      expect(content[0].text).not.toMatch(PAY_AGAIN)
      const [, since] = content[0].text.match(/does not know what was signed before (\S+) or by another server\. Send this one again only if you are sure that no equal payment was made\./)!
      expect(since >= started).toBe(true)
    }
  })

  it.each(forgetful)('does not say who sent a payment that took the place of this one if %s', async (_, opts) => {
    const pay = async (call: Awaited<ReturnType<typeof connect>>['call']) => (await call('send_transaction', { chainId: 31337, to: FRIEND, value: '5' })).structuredContent.hash as Hex
    const raws: Hex[] = []
    const spy = between((method, params) => { if (method !== 'eth_sendRawTransaction') return; raws.push(params[0]); return 'lost' })
    await changeFee()
    const first = await pay((await connect(opts())).call)
    await changeFee()
    const { call } = await connect(opts()) // after a restart, the agent asks again
    const hash = await pay(call)
    spy.mockRestore()
    await node('eth_sendRawTransaction', [raws[0]]) // it was out after all
    await mine()
    const { content: [{ text }], structuredContent } = await call('transaction_status', { hash })
    expect(structuredContent).toMatchObject({ hash: first, status: 'success', replaces: hash, warning: expect.stringContaining('does not know what was signed before') })
    expect(text).toMatch(/may have been sent for another request\. .* does not know what was signed before/)
    expect(text).not.toContain('the owner sent it')
  })

  it.each<[string, () => Promise<any>, string]>([
    ['cannot be read', async () => { throw new Error('no connection to the database') }, 'no connection to the database'],
    ['is not read in time', () => new Promise(() => {}), 'in time'],
  ])('does not call a payment failed because the audit log %s', async (_, read, why) => {
    const reading = vi.fn(read)
    const { call } = await connect({ audit: { append: async (record) => ({ ...record, seq: 1, prev: '', hash: '' }), read: reading } })
    fakeTime()
    const answer = call('transaction_status', { hash: `0x${'ab'.repeat(32)}` })
    await expect.poll(() => reading.mock.calls.length).toBe(1)
    const [{ isError, content, structuredContent }] = await Promise.all([answer, pass(60)])
    expect(isError).toBe(true)
    expect(content[0].text).toContain('does not mean that it failed')
    expect(content[0].text).toContain(why)
    expect(structuredContent).toBeUndefined()
  })

  it('does not call a payment failed because its receipt does not say whether it did', async () => {
    const { pay, status } = await wallet()
    const hash = await pay(5n)
    await mine()
    const { status: _, ...receipt } = await node('eth_getTransactionReceipt', [hash])
    between((method) => (method === 'eth_getTransactionReceipt' ? { result: receipt } : undefined))
    const { isError, text, result } = await status(hash)
    expect(isError).toBeFalsy()
    expect(text).toMatch(DO_NOT)
    expect(result).toMatchObject({ hash, status: 'unknown' })
  })

  it('does not call a payment failed because the node fails', async () => {
    const { pay, status } = await wallet()
    const hash = await pay(5n)
    await mine()
    between(() => 'lost')
    const { isError, text, result } = await status(hash)
    expect(isError).toBeFalsy()
    expect(text).toMatch(DO_NOT)
    expect(text).toContain('fetch failed')
    expect(result).toMatchObject({ hash, status: 'unknown' })
  }, 20_000)

  const slow = async (init: RequestInit, nonce: number) => {
    const { id, method } = JSON.parse(String(init.body))
    const answers: Record<string, unknown> = { eth_getTransactionReceipt: null, eth_getTransactionByHash: null, eth_getTransactionCount: toHex(nonce + 1), eth_chainId: toHex(31337), eth_blockNumber: '0xffffff' }
    await new Promise((r) => setTimeout(r, 9_000))
    return Response.json({ jsonrpc: '2.0', id, ...(method in answers ? { result: answers[method] } : noSuchMethod) })
  }
  it.each<[string, string, (init: RequestInit, nonce: number) => Promise<Response>, number?]>([
    ['never answers', 'timed out', (init) => new Promise((_, reject) => { init.signal!.addEventListener('abort', () => reject(init.signal!.reason)) })],
    ['takes 9 s for every answer, and has a long past to search', 'there was no answer in time', slow],
    ['takes 9 s for every answer, and there were many attempts with the same nonce', 'there was no answer in time', slow, 12],
  ])('answers before the client gives up after 60 s, and then stops looking, if the node %s', async (_, reason, between, attempts = 0) => {
    const { path, pay } = await wallet()
    const nonce = await nextNonce()
    for (let i = 0; i < attempts; i++) await pay(BigInt(10 + i), { lost: true })
    const hash = await pay(5n)
    const { call } = await connect({ audit: new FileAuditLog(path) })
    const asked = vi.spyOn(globalThis, 'fetch').mockImplementation((_url, init) => between(init!, nonce))
    fakeTime()
    const answer = call('transaction_status', { hash })
    await expect.poll(() => asked.mock.calls.length).toBeGreaterThan(0)
    const [{ isError, content, structuredContent }] = await Promise.all([answer, pass(60)])
    expect(isError).toBeFalsy()
    expect(content[0].text).toMatch(DO_NOT)
    expect(content[0].text).toContain(reason)
    expect(structuredContent).toMatchObject({ hash, status: 'unknown' })
    const requests = asked.mock.calls.length
    await pass(60)
    expect(asked.mock.calls.length).toBe(requests)
  }, 20_000)

  it('knows a payment that was out when the server was stopped', async () => {
    const dir = await mkdtemp(join(TMP, 'cli-'))
    await writeFile(join(dir, 'policy.json'), JSON.stringify(policy))
    const start = async () => {
      const client = new Client({ name: 'cli-test', version: '1.0.0' })
      await client.connect(new StdioClientTransport({
        command: process.execPath,
        args: ['--import', 'tsx', join(import.meta.dirname, '../src/cli.ts'), '--policy', join(dir, 'policy.json'), '--rpc', `31337=${RPC}`, '--state', join(dir, 'state'), '--approvals', 'none'],
        env: { ...process.env, TXFENCE_PRIVATE_KEY: KEY } as Record<string, string>,
        stderr: 'ignore',
      }))
      return client
    }
    const first = await start()
    const cut = first.callTool({ name: 'send_transaction', arguments: { chainId: 31337, to: FRIEND, value: '1000' } }).catch(() => 'no answer')
    await expect.poll(async () => (await node('txpool_status')).pending, { timeout: 10_000 }).toBe('0x1')
    await first.close()
    expect(await cut).toBe('no answer')
    await mine()
    const [entry] = (await readFile(join(dir, 'state', 'audit.jsonl'), 'utf8')).trim().split('\n').map((l) => JSON.parse(l) as AuditEntry)
    const second = await start()
    const found = (await second.callTool({ name: 'transaction_status', arguments: { hash: entry.result } })) as any
    await second.close()
    expect(found.structuredContent).toMatchObject({ hash: entry.result, status: 'success' })
  }, 30_000)
})
