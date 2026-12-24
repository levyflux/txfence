import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { spawn, spawnSync, type ChildProcess } from 'node:child_process'
import { createPublicClient, createWalletClient, custom, defineChain, http, parseEther, TimeoutError, toHex, type Address, type PublicClient } from 'viem'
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

  type RawLog = { address: string; topics: string[] }
  /** This node, but each call of a simulation keeps only the logs that `keep` picks, as a node that traces less would. */
  const tracing = (keep: (logs: RawLog[], call: { value?: string }) => RawLog[]) =>
    createPublicClient({
      chain,
      transport: custom({
        async request({ method, params }) {
          const result = await publicClient.request({ method, params } as any)
          if (method !== 'eth_simulateV1') return result
          const blocks = (params as any)[0].blockStateCalls
          return (result as any[]).map((block, b) => ({ ...block, calls: block.calls.map((c: any, i: number) => ({ ...c, logs: keep(c.logs, blocks[b].calls[i]) })) }))
        },
      }),
    })
  const native = (log: RawLog) => log.address.toLowerCase() === '0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee'
  /** Why a simulation cannot tell all native coin that leaves the account, on a node that does not log the native coin of the call. */
  const untracedCoin = 'node did not trace native transfers (no log of the native coin of the call)'
  const codesOf = ({ findings }: { findings: { code: string }[] }) => findings.map((f) => f.code)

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

    /** This node, but its simulations leave out the logs that `drop` picks, as nodes that ignore traceTransfers leave out those of native coin. */
    const without = (drop: (log: RawLog) => boolean) => tracing((logs) => logs.filter((log) => !drop(log)))

    it('still cannot tell all native coin on a node that does not trace native transfers, but counts what left the balance', async () => {
      const simulator = viemSimulator(without(native))
      expect(await simulator.simulate({ account: inner.address, chainId: 31337, to: FRIEND, value })).toEqual({ reverted: false, changes: [{ token: '0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee', diff: -value }], approvals: [], nativeUnverified: untracedCoin })
      expect(await simulator.simulate({ account: inner.address, chainId: 31337, to: REFUND, value })).toEqual({ reverted: false, changes: [], approvals: [], nativeUnverified: untracedCoin })
      // A token leaving the wallet is no sign that the node logs native coin.
      expect(await simulator.simulate({ account: inner.address, chainId: 31337, to: TAKER, value })).toEqual({ reverted: false, changes: [{ token: TAKER, diff: -20_000n }], approvals: [], nativeUnverified: untracedCoin })
      // Without native coin in the call, there is nothing to log.
      expect(await simulator.simulate({ account: inner.address, chainId: 31337, to: FRIEND, value: 0n })).toEqual({ reverted: false, changes: [], approvals: [] })
    })

    // Before, the simulation failed, and with onUnavailable: allow nothing checked the token that left.
    it('lets the policy decide about the native coin as if the simulation failed, and still checks what else leaves', async () => {
      const simulator = viemSimulator(without(native))
      const recipients = [...policy.recipients, { address: TAKER }]
      expect(codesOf(await createFence(inner, { policy: { ...policy, recipients }, simulator }).check({ chainId: 31337, to: TAKER, value }))).toEqual(['simulation-unavailable', 'simulated-unknown-outflow'])
      const lenient = { ...policy, recipients, simulation: { onUnavailable: 'allow' as const } }
      expect(await createFence(inner, { policy: lenient, simulator }).check({ chainId: 31337, to: TAKER, value })).toMatchObject({ verdict: 'deny', findings: [{ code: 'simulated-unknown-outflow' }] })
    })

    // The coin that comes back alone would look like a gain, but the balance shows that none came in.
    it('cannot tell it either if the node logs the coin that comes back, but not the coin that leaves the account', async () => {
      const leaving = (log: RawLog) => native(log) && BigInt(log.topics[1]) === BigInt(inner.address)
      expect(await viemSimulator(without(leaving)).simulate({ account: inner.address, chainId: 31337, to: REFUND, value })).toEqual({ reverted: false, changes: [], approvals: [], nativeUnverified: untracedCoin })
    })
  })

  describe('an account with EIP-7702 code', () => {
    // txfence never signs a delegation, but the key behind it can sign one elsewhere. The code of the account then runs
    // whenever something calls the account, and it can send native coin of the account, also in a call that sends none.
    const delegated = privateKeyToAccount('0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6') // anvil account #3
    const value = parseEther('0.6')
    // The code it delegates to: sends 0.6 eth to FRIEND, CALL(gas, FRIEND, 0.6 eth, 0, 0, 0, 0), then stops.
    const PAYS = '0x7777777777777777777777777777777777777771' as Address
    // Calls back whoever called it, without value, and keeps what came with the call: CALL(gas, CALLER, 0, 0, 0, 0, 0), then stops.
    const CALLBACK = '0x7777777777777777777777777777777777777772' as Address
    const NATIVE = '0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee'
    beforeAll(async () => {
      await publicClient.request({ method: 'anvil_setCode', params: [PAYS, `0x60006000600060007f${toHex(value, { size: 32 }).slice(2)}73${FRIEND.slice(2)}5af15000`] } as any)
      await publicClient.request({ method: 'anvil_setCode', params: [CALLBACK, '0x60006000600060006000335af15000'] } as any)
      await publicClient.request({ method: 'anvil_setCode', params: [delegated.address, `0xef0100${PAYS.slice(2)}`] } as any)
    })

    // anvil logs the native coin of the call itself first, before anything that the call does.
    const ownValue = (logs: RawLog[], call: { value?: string }) => (BigInt(call.value ?? 0) > 0n ? logs.findIndex(native) : -1)
    /** Logs no native coin at all. */
    const untraced = tracing((logs) => logs.filter((log) => !native(log)))
    /** Logs the native coin that code sends, but not the coin of the call itself. */
    const codeOnly = tracing((logs, call) => logs.filter((_, i) => i !== ownValue(logs, call)))
    /** Logs the native coin of the call itself, but none that code sends. */
    const callOnly = tracing((logs, call) => logs.filter((log, i) => !native(log) || i === ownValue(logs, call)))

    const simulate = (client: PublicClient, value: bigint) => viemSimulator(client).simulate({ account: delegated.address, chainId: 31337, to: CALLBACK, value })
    const check = async (client: PublicClient, perTx: string, value: bigint) => {
      const limited = { ...policy, assets: [{ ...policy.assets[0], perTx: parseEther(perTx).toString() }], recipients: [...policy.recipients, { address: CALLBACK }] }
      const { verdict, findings } = await createFence(delegated, { policy: limited, simulator: viemSimulator(client) }).check({ chainId: 31337, to: CALLBACK, value })
      return { verdict, codes: findings.map((f) => f.code) }
    }

    it('shows the coin that its code sends, on a node that traces native transfers', async () => {
      // 0.6 eth to CALLBACK, which calls the account, whose code sends another 0.6 eth to FRIEND.
      expect(await simulate(publicClient, value)).toEqual({ reverted: false, changes: [{ token: NATIVE, diff: -2n * value }], approvals: [] })
      expect(await check(publicClient, '1', value)).toEqual({ verdict: 'deny', codes: ['over-per-tx'] })
      // The code sends 0.6 eth also when the call has no value.
      expect(await simulate(publicClient, 0n)).toEqual({ reverted: false, changes: [{ token: NATIVE, diff: -value }], approvals: [] })
      expect(await check(publicClient, '0.5', 0n)).toEqual({ verdict: 'deny', codes: ['over-per-tx'] })
    })

    // Before, the simulation showed only the 0.6 eth that the code sends, and the transaction was allowed.
    it('cannot tell all native coin on a node that does not log the native coin of the call itself, but counts what left the balance', async () => {
      expect(await simulate(codeOnly, value)).toEqual({ reverted: false, changes: [{ token: NATIVE, diff: -2n * value }], approvals: [], nativeUnverified: untracedCoin })
      expect(await check(codeOnly, '1', value)).toEqual({ verdict: 'deny', codes: ['simulation-unavailable', 'over-per-tx'] })
    })

    // Before, the simulation showed nothing leaving, and the transaction was allowed.
    it('counts what left the balance on a node that does not trace native transfers, also for a call without native coin', async () => {
      expect(await simulate(untraced, 0n)).toEqual({ reverted: false, changes: [{ token: NATIVE, diff: -value }], approvals: [] })
      expect(await check(untraced, '0.5', 0n)).toEqual({ verdict: 'deny', codes: ['over-per-tx'] })
      expect(await check(untraced, '1', 0n)).toEqual({ verdict: 'allow', codes: [] })
    })

    // Before, the simulation showed only the native coin of the call, or nothing, and the transaction was allowed.
    it('counts what left the balance on a node that logs the native coin of the call itself, but none that code sends', async () => {
      expect(await simulate(callOnly, value)).toEqual({ reverted: false, changes: [{ token: NATIVE, diff: -2n * value }], approvals: [] })
      expect(await check(callOnly, '1', value)).toEqual({ verdict: 'deny', codes: ['over-per-tx'] })
      expect(await simulate(callOnly, 0n)).toEqual({ reverted: false, changes: [{ token: NATIVE, diff: -value }], approvals: [] })
      expect(await check(callOnly, '0.5', 0n)).toEqual({ verdict: 'deny', codes: ['over-per-tx'] })
      // To the wei: this node logs 1 less than the code sends.
      const less = tracing((logs) => logs.map((log) => (native(log) ? { ...log, data: toHex(BigInt(log.data) - 1n, { size: 32 }) } : log)))
      expect(await simulate(less, 0n)).toEqual({ reverted: false, changes: [{ token: NATIVE, diff: -value }], approvals: [] })
    })

    // The log that the code writes then looks like the log of the call itself, but the balance shows all that left.
    it('counts all that left on a node that does not log the native coin of the call, also when the code sends the same coin to the same address', async () => {
      const twice = privateKeyToAccount('0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a') // anvil account #4
      // Its code sends 0.6 eth to whoever called the account: CALL(gas, CALLER, 0.6 eth, 0, 0, 0, 0), then stops.
      const PAYS_CALLER = '0x7777777777777777777777777777777777777773' as Address
      // Calls back whoever called it the first time only, without value, and keeps what came with the calls.
      // SLOAD(0), JUMPI to the end if set, SSTORE(0, 1), CALL(gas, CALLER, 0, 0, 0, 0, 0), JUMPDEST, STOP.
      const ONCE = '0x7777777777777777777777777777777777777774' as Address
      await publicClient.request({ method: 'anvil_setCode', params: [PAYS_CALLER, `0x60006000600060007f${toHex(value, { size: 32 }).slice(2)}335af15000`] } as any)
      await publicClient.request({ method: 'anvil_setCode', params: [ONCE, '0x600054601957600160005560006000600060006000335af1505b00'] } as any)
      await publicClient.request({ method: 'anvil_setCode', params: [twice.address, `0xef0100${PAYS_CALLER.slice(2)}`] } as any)
      const tx = { account: twice.address, chainId: 31337, to: ONCE, value }
      expect(await viemSimulator(publicClient).simulate(tx)).toEqual({ reverted: false, changes: [{ token: NATIVE, diff: -2n * value }], approvals: [] })
      expect(await viemSimulator(codeOnly).simulate(tx)).toEqual({ reverted: false, changes: [{ token: NATIVE, diff: -2n * value }], approvals: [] })
    })


    // anvil 1.7.1, like reth before 2.9, logs the coin of a call before the call, and keeps that log if the call fails. It
    // logs none that leaves by SELFDESTRUCT. A node that logs both as they are shows more leaving than the policy allows.
    it.each([
      // CALL(gas, CALLER, 1000 eth, 0, 0, 0, 0), which fails because it does not have them, CALL(gas, CALLER, 0, 0, 0, 0, 0), then stops.
      ['a contract pretends to send it coin', `0x60006000600060007f${toHex(parseEther('1000'), { size: 32 }).slice(2)}335af15060006000600060006000335af15000`, delegated, value],
      ['its code sends all of its coin with SELFDESTRUCT', '0x60006000600060006000335af15000', privateKeyToAccount('0x8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba'), 0n], // anvil account #5
    ] as const)('does not let more than the policy allows leave when %s', async (_, code, account, sent) => {
      const [CALLS, DESTROYS] = ['0x7777777777777777777777777777777777777778', '0x777777777777777777777777777777777777777a'] as Address[]
      await publicClient.request({ method: 'anvil_setCode', params: [CALLS, code] } as any)
      if (account !== delegated) {
        await publicClient.request({ method: 'anvil_setCode', params: [DESTROYS, `0x73${FRIEND.slice(2)}ff`] } as any)
        await publicClient.request({ method: 'anvil_setCode', params: [account.address, `0xef0100${DESTROYS.slice(2)}`] } as any)
      }
      const limited = { ...policy, assets: [{ ...policy.assets[0], perTx: parseEther('1').toString() }], recipients: [...policy.recipients, { address: CALLS }] }
      const fence = createFence(account, { policy: limited, simulator: viemSimulator(publicClient) })
      expect((await fence.check({ chainId: 31337, to: CALLS, value: sent })).verdict).toBe('deny')
    })

    // A node may log coin leaving that did not leave, or not carry the state of one call to the next: then the logs are right.
    it('counts the logs where they show more leaving than the balance', async () => {
      // The read after the call sees the balance from before it.
      const stateless = createPublicClient({
        chain,
        transport: custom({
          async request({ method, params }) {
            const result = await publicClient.request({ method, params } as any)
            if (method !== 'eth_simulateV1') return result
            return (result as any[]).map((block) => ({ ...block, calls: block.calls.map((c: any, i: number) => (i === 2 ? { ...c, returnData: block.calls[0].returnData } : c)) }))
          },
        }),
      })
      expect(await simulate(stateless, value)).toEqual({ reverted: false, changes: [{ token: NATIVE, diff: -2n * value }], approvals: [] })
      // Logs the native coin of the call twice.
      const twice = tracing((logs) => [...logs, ...logs.filter(native).slice(0, 1)])
      expect(await simulate(twice, value)).toEqual({ reverted: false, changes: [{ token: NATIVE, diff: -3n * value }], approvals: [] })
    })

    // On a chain whose native coin is also an ERC-20 token, such as Celo, a node logs a transfer of that token, but not the
    // coin that leaves the balance with it. This contract imitates it: it reports 0.6 eth of its token going from the wallet
    // that signed to FRIEND, and calls the account back, whose code sends 0.6 eth to FRIEND on a node that does not log it.
    it('counts a token that is also the native coin as both, so both have to be allowed assets', async () => {
      const NATIVE_TOKEN = '0x7777777777777777777777777777777777777778' as Address
      const transfer = 'ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef'
      // MSTORE(0, 0.6 eth), LOG3(0, 32, Transfer, ORIGIN, FRIEND), CALL(gas, CALLER, 0, 0, 0, 0, 0), then stops.
      await publicClient.request({ method: 'anvil_setCode', params: [NATIVE_TOKEN, `0x7f${toHex(value, { size: 32 }).slice(2)}60005273${FRIEND.slice(2)}327f${transfer}60206000a360006000600060006000335af15000`] } as any)
      const tx = { chainId: 31337, to: NATIVE_TOKEN, value: 0n }
      expect(await viemSimulator(untraced).simulate({ ...tx, account: delegated.address })).toEqual({ reverted: false, changes: [{ token: NATIVE_TOKEN.toLowerCase(), diff: -value }, { token: NATIVE, diff: -value }], approvals: [] })
      const token = { id: 'celo', chain: 'eip155:31337', address: NATIVE_TOKEN, decimals: 18, perTx: parseEther('1').toString() }
      const both = { ...policy, assets: [...policy.assets, token], recipients: [...policy.recipients, { address: NATIVE_TOKEN }] }
      const fence = (assets: (typeof both)['assets']) => createFence(delegated, { policy: { ...both, assets }, simulator: viemSimulator(untraced) })
      expect(await fence(both.assets).check(tx)).toMatchObject({ verdict: 'allow', findings: [] })
      expect(codesOf(await fence([token]).check(tx))).toEqual(['simulated-unknown-outflow'])
    })

    // To see this, the simulation reads the balance of the account before and after the call.
    it('reads the balance with code at a new address each time, which the call cannot know', async () => {
      const readers: string[] = []
      const watched = createPublicClient({
        chain,
        transport: custom({
          async request({ method, params }) {
            if (method === 'eth_simulateV1') readers.push(...(params as any)[0].blockStateCalls.flatMap((block: any) => Object.keys(block.stateOverrides ?? {})))
            return publicClient.request({ method, params } as any)
          },
        }),
      })
      for (let i = 0; i < 2; i++) expect(await viemSimulator(watched).simulate({ account: inner.address, chainId: 31337, to: FRIEND, value })).toEqual({ reverted: false, changes: [{ token: NATIVE, diff: -value }], approvals: [] })
      expect(readers).toHaveLength(2)
      expect(readers[0]).not.toBe(readers[1])
    })

    it('cannot tell all native coin on a node that does not take state overrides, whatever the account', async () => {
      const overridesIgnored = createPublicClient({
        chain,
        transport: custom({
          async request({ method, params }) {
            if (method !== 'eth_simulateV1') return publicClient.request({ method, params } as any)
            const [request, ...rest] = params as any[]
            const blockStateCalls = request.blockStateCalls.map(({ stateOverrides, ...block }: any) => block)
            return publicClient.request({ method, params: [{ ...request, blockStateCalls }, ...rest] } as any)
          },
        }),
      })
      expect(await viemSimulator(overridesIgnored).simulate({ account: inner.address, chainId: 31337, to: FRIEND, value: 0n })).toEqual({ reverted: false, changes: [], approvals: [], nativeUnverified: 'node did not return the balance of the account (stateOverrides unsupported)' })
      const { verdict, findings } = await createFence(inner, { policy, simulator: viemSimulator(overridesIgnored) }).check({ chainId: 31337, to: FRIEND, value: parseEther('0.1') })
      expect({ verdict, codes: findings.map((f) => f.code) }).toEqual({ verdict: 'deny', codes: ['simulation-unavailable'] })
      // A call that reverts needs no balance: it moves nothing.
      const REVERTS = '0x7777777777777777777777777777777777777775' as Address // PUSH1 0, PUSH1 0, REVERT
      await publicClient.request({ method: 'anvil_setCode', params: [REVERTS, '0x60006000fd'] } as any)
      const reverted = await viemSimulator(overridesIgnored).simulate({ account: inner.address, chainId: 31337, to: REVERTS, value: 0n })
      expect(reverted).toMatchObject({ reverted: true, changes: [] })
      expect(reverted.nativeUnverified).toBeUndefined()
    })

    // If the call leaves enough gas to start the read after it, but not to end it, geth and reth answer that the read failed.
    it('cannot tell all native coin if a read fails, and does not blame state overrides for it', async () => {
      const starved = createPublicClient({
        chain,
        transport: custom({
          async request({ method, params }) {
            const result = await publicClient.request({ method, params } as any)
            if (method !== 'eth_simulateV1') return result
            return (result as any[]).map((block) => ({ ...block, calls: block.calls.map((c: any, i: number) => (i === 2 ? { ...c, status: '0x0', returnData: '0x', logs: [], error: { code: -32015, message: 'out of gas' } } : c)) }))
          },
        }),
      })
      expect(await viemSimulator(starved).simulate({ account: inner.address, chainId: 31337, to: FRIEND, value })).toEqual({
        reverted: false,
        changes: [{ token: NATIVE, diff: -value }],
        approvals: [],
        nativeUnverified: 'node did not return the balance of the account (a read failed, as when the call leaves too little gas for the read after it)',
      })
    })

    // Nodes like geth and reth give a call without a gas limit all the gas left in the block. If the call uses it all, none
    // is left for the read after it, and the node turns down the whole simulation. anvil does not, so this node imitates it.
    describe('on a node that turns down the reads of the balance', () => {
      // Reports 20000 of its own token going from the wallet that signed to itself: LOG3(Transfer, ORIGIN, ADDRESS), then stops.
      const TAKES = '0x7777777777777777777777777777777777777777' as Address
      const REVERTS = '0x7777777777777777777777777777777777777775' as Address // PUSH1 0, PUSH1 0, REVERT, as above
      beforeAll(async () => {
        await publicClient.request({ method: 'anvil_setCode', params: [TAKES, '0x614e2060005230327fddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef60206000a300'] } as any)
        await publicClient.request({ method: 'anvil_setCode', params: [REVERTS, '0x60006000fd'] } as any)
      })
      /** Turns down a simulation with the reads, and also the call alone if `alone`. Counts the simulations that it gets. */
      const turnsDown = (alone = false, error: Error = Object.assign(new Error('intrinsic gas too low: have 0, want 21000'), { code: -38013 })) => {
        const asked: number[] = []
        const client = createPublicClient({
          chain,
          transport: custom(
            {
              async request({ method, params }) {
                if (method !== 'eth_simulateV1') return publicClient.request({ method, params } as any)
                const calls = (params as any)[0].blockStateCalls[0].calls.length
                asked.push(calls)
                if (calls > 1 || alone) throw error
                return publicClient.request({ method, params } as any)
              },
            },
            { retryCount: 0 },
          ),
        })
        return { client, asked }
      }
      const turnedDown = 'node turned down the reads of the balance around the call: intrinsic gas too low: have 0, want 21000'
      /** The error and what caused it. */
      const causes = (error: any): unknown[] => (error ? [error, ...causes(error.cause)] : [])

      it('simulates the call alone, as before, and cannot tell all native coin', async () => {
        const { client, asked } = turnsDown()
        expect(await viemSimulator(client).simulate({ account: delegated.address, chainId: 31337, to: CALLBACK, value })).toEqual({ reverted: false, changes: [{ token: NATIVE, diff: -2n * value }], approvals: [], nativeUnverified: turnedDown })
        expect(asked).toEqual([3, 1])
        // A call that reverts moves nothing.
        const reverted = await viemSimulator(client).simulate({ account: inner.address, chainId: 31337, to: REVERTS, value: 0n })
        expect(reverted).toMatchObject({ reverted: true, changes: [] })
        expect(reverted.nativeUnverified).toBeUndefined()
      })

      // Without the call alone, a transaction could make the simulation fail, and with onUnavailable: allow, nothing would check the token that left.
      it('lets the policy decide about the native coin, and still checks what else leaves', async () => {
        const recipients = [...policy.recipients, { address: TAKES }]
        const simulator = viemSimulator(turnsDown().client)
        expect(codesOf(await createFence(inner, { policy: { ...policy, recipients }, simulator }).check({ chainId: 31337, to: TAKES, value: 0n }))).toEqual(['simulation-unavailable', 'simulated-unknown-outflow'])
        const lenient = { ...policy, recipients, simulation: { onUnavailable: 'allow' as const } }
        expect(await createFence(inner, { policy: lenient, simulator }).check({ chainId: 31337, to: TAKES, value: 0n })).toMatchObject({ verdict: 'deny', findings: [{ code: 'simulated-unknown-outflow' }] })
      })

      it('fails the simulation if the node turns down the call alone too', async () => {
        const both = turnsDown(true)
        await expect(viemSimulator(both.client).simulate({ account: inner.address, chainId: 31337, to: FRIEND, value })).rejects.toThrow('intrinsic gas too low')
        expect(both.asked).toEqual([3, 1])
      })

      // The node would most likely turn down the call alone too: asking again would only make the agent wait longer.
      it.each([
        ['did not answer in time', new TimeoutError({ body: {}, url: 'http://127.0.0.1' })],
        ['did not answer in time, in the words of another copy of viem', Object.assign(new Error('The request took too long to respond.'), { name: 'TimeoutError' })],
        ['did not answer a gateway in time', Object.assign(new Error('Gateway Timeout'), { status: 504 })],
        ['took too long to get the request', Object.assign(new Error('Request Timeout'), { status: 408 })],
        ['does not serve eth_simulateV1', Object.assign(new Error('rpc method is not whitelisted'), { code: -32601 })],
        ['does not support eth_simulateV1', Object.assign(new Error('method not supported'), { code: -32004 })],
      ])('does not ask again if the node %s', async (_, error) => {
        const { client, asked } = turnsDown(true, error)
        const thrown = await viemSimulator(client).simulate({ account: inner.address, chainId: 31337, to: FRIEND, value }).catch((e) => e)
        expect(causes(thrown)).toContain(error)
        expect(asked).toEqual([3])
      })

      // A transaction can make the request with the reads too large for the node, but not the call alone.
      it('asks again for other errors, also if the node finds the request too large', async () => {
        const { client, asked } = turnsDown(false, Object.assign(new Error('Payload Too Large'), { status: 413 }))
        expect(await viemSimulator(client).simulate({ account: inner.address, chainId: 31337, to: FRIEND, value })).toEqual({
          reverted: false,
          changes: [{ token: NATIVE, diff: -value }],
          approvals: [],
          nativeUnverified: 'node turned down the reads of the balance around the call: Payload Too Large (HTTP 413)',
        })
        expect(asked).toEqual([3, 1])
      })

      // A key that the transport does not know, as in a URL with a password, but that the fence has in secretUrls.
      it('hides all of a key that the fence knows, also where the node said more than fits', async () => {
        const key = 'Kq7Zt2Vb9Rm4Ws8Lp3Hd6Jf1.Ng5Yc0Xe2Ua7Ob4Ii9Mx3Sy8.Tz6Gw1Rv5Qa0Pb7Lc2Kd9Je4.Hf3Gg8Fh1Ei6Dj0Ck5Bl2Am7'
        // The node says the key, then more, and the key again where the text is cut.
        const said = `quota of project ${key} used up. ${'x '.repeat(157)}${key} tail`
        const { client } = turnsDown(false, Object.assign(new Error(said), { code: 3 }))
        const fence = createFence(inner, { policy, simulator: viemSimulator(client), secretUrls: [`https://user:${key}@node.example/v3`] })
        const { message } = (await fence.check({ chainId: 31337, to: FRIEND, value })).findings.find((f) => f.code === 'simulation-unavailable')!
        expect(message).toContain('[hidden]')
        const pieces = [...Array(key.length - 5).keys()].map((i) => key.slice(i, i + 6))
        expect(pieces.filter((piece) => message.includes(piece))).toEqual([])
      })

      // As when the simulation fails, also without secretUrls.
      it('hides the URL of the node in what the node said', async () => {
        const url = 'https://node.example/v3/s3cr3tKEY0123456789'
        const { client } = turnsDown(false, Object.assign(new Error('quota of project s3cr3tKEY0123456789 used up'), { code: 3, url }))
        const { nativeUnverified } = await viemSimulator(client).simulate({ account: inner.address, chainId: 31337, to: FRIEND, value })
        expect(nativeUnverified).toBe('node turned down the reads of the balance around the call: quota of project [hidden] used up')
      })
    })

    it('does not fail it for native coin that comes in without a log', async () => {
      // Sends 0.1 eth of its own to whoever calls it: CALL(gas, CALLER, 0.1 eth, 0, 0, 0, 0), then stops.
      const GIFT = '0x7777777777777777777777777777777777777776' as Address
      const gift = parseEther('0.1')
      await publicClient.request({ method: 'anvil_setCode', params: [GIFT, `0x60006000600060007f${toHex(gift, { size: 32 }).slice(2)}335af15000`] } as any)
      await publicClient.request({ method: 'anvil_setBalance', params: [GIFT, toHex(parseEther('1'))] } as any)
      const tx = { account: inner.address, chainId: 31337, to: GIFT, value: 0n }
      expect(await viemSimulator(publicClient).simulate(tx)).toEqual({ reverted: false, changes: [{ token: NATIVE, diff: gift }], approvals: [] })
      // Without the log, the account only looks poorer than it gets.
      expect(await viemSimulator(untraced).simulate(tx)).toEqual({ reverted: false, changes: [], approvals: [] })
    })
  })
})
