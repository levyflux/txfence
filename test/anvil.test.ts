import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { spawn, spawnSync, type ChildProcess } from 'node:child_process'
import { createPublicClient, createWalletClient, defineChain, http, parseEther, type Address } from 'viem'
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
})
