import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { spawn, spawnSync, type ChildProcess } from 'node:child_process'
import { createPublicClient, createWalletClient, custom, defineChain, http, parseEther, type Address } from 'viem'
import { privateKeyToAccount } from 'viem/accounts'
import { createFence, findPolicyDenied, MemoryAuditLog, viemSimulator } from '../src/index.js'

// Runs only where Foundry's anvil is installed. Local chain, test keys, nothing leaves this machine.
const hasAnvil = spawnSync('anvil', ['--version']).status === 0
const PORT = 18545 + Math.floor(Math.random() * 1000)
const chain = defineChain({ id: 31337, name: 'anvil', nativeCurrency: { name: 'ETH', symbol: 'ETH', decimals: 18 }, rpcUrls: { default: { http: [`http://127.0.0.1:${PORT}`] } } })
const inner = privateKeyToAccount('0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80')
const FRIEND = '0x70997970C51812dc3A010C7d01b50e0d17dc79C8' as Address // anvil account #1
const STRANGER = '0x6666666666666666666666666666666666666666' as Address

describe.skipIf(!hasAnvil)('against a local anvil node', () => {
  let anvil: ChildProcess
  const publicClient = createPublicClient({ chain, transport: http() })

  beforeAll(async () => {
    anvil = spawn('anvil', ['--port', String(PORT), '--silent'], { stdio: 'ignore' })
    for (let i = 0; i < 50; i++) {
      try {
        await publicClient.getChainId()
        return
      } catch {
        await new Promise((r) => setTimeout(r, 100))
      }
    }
    throw new Error('anvil did not start')
  })
  afterAll(() => anvil?.kill())

  const policy = {
    version: 1 as const,
    chains: ['eip155:31337'],
    assets: [{ id: 'eth', chain: 'eip155:31337', perTx: parseEther('1').toString(), windows: [{ seconds: 3600, max: parseEther('3').toString() }] }],
    recipients: [{ address: FRIEND, label: 'friend' }],
  }

  it('sends an allowed transfer through a normal viem wallet client', async () => {
    const audit = new MemoryAuditLog()
    const fence = createFence(inner, { policy, audit })
    const wallet = createWalletClient({ account: fence.account, chain, transport: http() })
    const before = await publicClient.getBalance({ address: FRIEND })
    const hash = await wallet.sendTransaction({ to: FRIEND, value: parseEther('0.25') })
    await publicClient.waitForTransactionReceipt({ hash })
    expect((await publicClient.getBalance({ address: FRIEND })) - before).toBe(parseEther('0.25'))
    // The audit log records the hash of the exact signed transaction that went on chain.
    expect(audit.entries[0].result).toBe(hash)
  })

  it('blocks a transfer to a stranger before anything reaches the node', async () => {
    const fence = createFence(inner, { policy })
    const wallet = createWalletClient({ account: fence.account, chain, transport: http() })
    const before = await publicClient.getTransactionCount({ address: inner.address })
    const error = await wallet.sendTransaction({ to: STRANGER, value: 1n }).catch((e) => e)
    expect(findPolicyDenied(error)?.findings.map((f) => f.code)).toContain('unknown-recipient')
    expect(await publicClient.getTransactionCount({ address: inner.address })).toBe(before)
  })

  it('simulates with eth_simulateV1 and reads the real balance change', async () => {
    const simulator = viemSimulator(publicClient)
    const result = await simulator.simulate({ account: inner.address, chainId: 31337, to: FRIEND, value: parseEther('0.5'), data: undefined })
    expect(result.reverted).toBe(false)
    expect(result.changes).toEqual([{ token: '0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee', diff: -parseEther('0.5') }])
  })

  it('signs through the simulator and charges the simulated outflow', async () => {
    const audit = new MemoryAuditLog()
    const fence = createFence(inner, { policy, audit, simulator: viemSimulator(publicClient) })
    const wallet = createWalletClient({ account: fence.account, chain, transport: http() })
    const hash = await wallet.sendTransaction({ to: FRIEND, value: parseEther('0.1') })
    await publicClient.waitForTransactionReceipt({ hash })
    expect(audit.entries[0].simulation).toMatchObject({ ran: true, reverted: false })
  })

  it('refuses a simulator pointed at the wrong chain', async () => {
    await expect(viemSimulator(publicClient).simulate({ account: inner.address, chainId: 196, to: FRIEND, value: 1n })).rejects.toThrow(/chain 31337/)
  })

  describe('native coin that comes back', () => {
    // Sends all native coin that comes with a call back to the caller: CALL(gas, CALLER, CALLVALUE, 0, 0, 0, 0), then stops.
    const REFUND = '0x5555555555555555555555555555555555555555' as Address
    const refund = '600060006000600034335af15000'
    // Does the same, but first reports 20000 of its own token going from the wallet that signed to itself: LOG3(Transfer, ORIGIN, ADDRESS).
    const TAKER = '0x5555555555555555555555555555555555555556' as Address
    const TRANSFER = 'ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef'
    const value = parseEther('0.6')
    beforeAll(async () => {
      await publicClient.request({ method: 'anvil_setCode', params: [REFUND, `0x${refund}`] } as any)
      await publicClient.request({ method: 'anvil_setCode', params: [TAKER, `0x614e2060005230327f${TRANSFER}60206000a3${refund}`] } as any)
    })

    it('is no change of balance, and the policy decides on the value alone', async () => {
      const simulator = viemSimulator(publicClient)
      expect(await simulator.simulate({ account: inner.address, chainId: 31337, to: REFUND, value })).toEqual({ reverted: false, changes: [], approvals: [] })
      const fence = createFence(inner, { policy: { ...policy, recipients: [...policy.recipients, { address: REFUND }] }, simulator })
      expect(await fence.check({ chainId: 31337, to: REFUND, value })).toMatchObject({ verdict: 'allow', findings: [], simulation: { reverted: false, changes: [] } })
    })

    it('is no change of balance either when the account pays itself', async () => {
      expect(await viemSimulator(publicClient).simulate({ account: inner.address, chainId: 31337, to: inner.address, value })).toEqual({ reverted: false, changes: [], approvals: [] })
    })

    // Before, the simulation failed here, and with onUnavailable: allow nothing checked the token that left.
    it('does not hide what else leaves the wallet, also where the policy lets a failed simulation through', async () => {
      const simulator = viemSimulator(publicClient)
      const lenient = { ...policy, recipients: [...policy.recipients, { address: TAKER }], simulation: { onUnavailable: 'allow' as const } }
      const checked = await createFence(inner, { policy: lenient, simulator }).check({ chainId: 31337, to: TAKER, value })
      expect(checked.findings.map((f) => f.code)).toEqual(['simulated-unknown-outflow'])
      expect(checked.verdict).toBe('deny')
      expect(await simulator.simulate({ account: inner.address, chainId: 31337, to: TAKER, value })).toEqual({ reverted: false, changes: [{ token: TAKER, diff: -20_000n }], approvals: [] })
    })

    type RawLog = { address: string; topics: string[] }
    /** This node, but its simulations leave out the logs that `drop` picks, as nodes that ignore traceTransfers leave out those of native coin. */
    const without = (drop: (log: RawLog) => boolean) =>
      createPublicClient({
        chain,
        transport: custom({
          async request({ method, params }) {
            const result = await publicClient.request({ method, params } as any)
            if (method !== 'eth_simulateV1') return result
            return (result as any[]).map((block) => ({ ...block, calls: block.calls.map((c: any) => ({ ...c, logs: c.logs.filter((log: RawLog) => !drop(log)) })) }))
          },
        }),
      })

    const native = (log: RawLog) => log.address.toLowerCase() === '0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee'

    it('still fails the simulation on a node that does not trace native transfers', async () => {
      // A token leaving the wallet is no sign that the node logs native coin.
      for (const to of [FRIEND, REFUND, TAKER]) {
        await expect(viemSimulator(without(native)).simulate({ account: inner.address, chainId: 31337, to, value })).rejects.toThrow('node did not trace native transfers')
      }
      // Without native coin in the call, there is nothing to log.
      expect(await viemSimulator(without(native)).simulate({ account: inner.address, chainId: 31337, to: FRIEND, value: 0n })).toEqual({ reverted: false, changes: [], approvals: [] })
    })

    // The coin that comes back alone would look like a gain.
    it('fails it too if the node logs the coin that comes back, but not the coin that leaves the account', async () => {
      const leaving = (log: RawLog) => native(log) && BigInt(log.topics[1]) === BigInt(inner.address)
      await expect(viemSimulator(without(leaving)).simulate({ account: inner.address, chainId: 31337, to: REFUND, value })).rejects.toThrow('node did not trace native transfers')
    })
  })
})
