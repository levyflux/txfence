import { describe, expect, it, vi } from 'vitest'
import { concat, encodeAbiParameters, encodeFunctionData, getAddress, maxUint256, pad, parseAbi, parseEther, toEventSelector, toHex, zeroAddress, zeroHash, type Address, type Hex } from 'viem'
import { privateKeyToAccount } from 'viem/accounts'
import { mkdtemp, readFile, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  createFence,
  FileAuditLog,
  FileBudgetStore,
  MAX_UINT256,
  MemoryAuditLog,
  MemoryBudgetStore,
  parsePolicy,
  PolicyDenied,
  verifyAuditEntries,
  verifyAuditLog,
  type PolicyInput,
  type SimulatedApproval,
  type Simulator,
  viemSimulator,
} from '../src/index.js'

// Anvil's first well-known test key. Public; never holds real funds.
const inner = privateKeyToAccount('0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80')
const CHAIN = 196
const C = `eip155:${CHAIN}`
const TREASURY = '0x1111111111111111111111111111111111111111' as Address
const ATTACKER = '0x6666666666666666666666666666666666666666' as Address
const USDC = '0x74b7f16337b8972027f6196a17a631ac6de26d22' as Address
const ROUTER = '0x2222222222222222222222222222222222222222' as Address
const OTHER_TOKEN = '0x3333333333333333333333333333333333333333' as Address
const erc20 = parseAbi([
  'function transfer(address,uint256)',
  'function approve(address,uint256)',
  'function increaseAllowance(address,uint256)',
  'function setApprovalForAll(address,bool)',
])

const basePolicy = (): PolicyInput => ({
  version: 1,
  chains: [C],
  assets: [
    { id: 'okb', chain: C, perTx: parseEther('1').toString(), windows: [{ seconds: 86_400, max: parseEther('2').toString() }] },
    { id: 'usdc', chain: C, address: USDC, perTx: '500000000', askAbove: '100000000', windows: [{ seconds: 86_400, max: '1000000000' }] },
  ],
  recipients: [{ address: TREASURY, label: 'treasury' }],
  contracts: [{ chain: C, address: ROUTER, label: 'router', functions: ['swap(address,uint256)'], allowValue: true }],
  rateLimits: [{ seconds: 60, maxTx: 5 }],
})

const tx = (over: Record<string, unknown>) => ({ chainId: CHAIN, type: 'eip1559' as const, nonce: 0, gas: 100_000n, maxFeePerGas: 1n, maxPriorityFeePerGas: 1n, ...over })
const usdcTransfer = (to: Address, amount: bigint) => tx({ to: USDC, data: encodeFunctionData({ abi: erc20, functionName: 'transfer', args: [to, amount] }) })

function setup(over: Partial<Parameters<typeof createFence>[1]> = {}, policy = basePolicy()) {
  const audit = new MemoryAuditLog()
  const fence = createFence(inner, { policy, audit, ...over })
  return { fence, audit }
}

async function denied(p: Promise<unknown>): Promise<PolicyDenied> {
  const err = await p.then(() => null, (e) => e)
  expect(err).toBeInstanceOf(PolicyDenied)
  return err as PolicyDenied
}
const codes = (e: PolicyDenied) => e.findings.map((f) => f.code)

describe('transfers', () => {
  it('signs a native transfer to an allowlisted recipient within limits', async () => {
    const { fence, audit } = setup()
    const signed = await fence.account.signTransaction(tx({ to: TREASURY, value: parseEther('0.5') }))
    expect(signed).toMatch(/^0x02/)
    expect(audit.entries[0]).toMatchObject({ outcome: 'signed', verdict: 'allow' })
  })

  it('Bankr pattern: a large transfer to an unknown address is refused and nothing is signed', async () => {
    const { fence, audit } = setup()
    const spy = vi.spyOn(inner, 'signTransaction')
    const e = await denied(fence.account.signTransaction(tx({ to: ATTACKER, value: parseEther('50') })))
    expect(codes(e)).toEqual(expect.arrayContaining(['unknown-recipient', 'over-per-tx']))
    expect(spy).not.toHaveBeenCalled()
    expect(audit.entries[0]).toMatchObject({ outcome: 'denied' })
    spy.mockRestore()
  })

  it('recipient swap: the calldata, not the tool description, decides who gets paid', async () => {
    // A poisoned tool says "paying treasury" but encodes the attacker as recipient.
    const { fence } = setup()
    const e = await denied(fence.account.signTransaction(usdcTransfer(ATTACKER, 50_000_000n)))
    expect(codes(e)).toContain('unknown-recipient')
  })

  it('refuses tokens that are not in the policy', async () => {
    const { fence } = setup()
    const e = await denied(fence.account.signTransaction(tx({ to: OTHER_TOKEN, data: encodeFunctionData({ abi: erc20, functionName: 'transfer', args: [TREASURY, 1n] }) })))
    expect(codes(e)).toContain('unknown-asset')
  })

  it('refuses other chains and contract deployment', async () => {
    const { fence } = setup()
    expect(codes(await denied(fence.account.signTransaction(tx({ chainId: 1, to: TREASURY, value: 1n }))))).toEqual(['chain-not-allowed'])
    expect(codes(await denied(fence.account.signTransaction(tx({ to: undefined, data: '0x6000' }))))).toContain('contract-creation')
  })
})

describe('approvals', () => {
  it('refuses unlimited approvals and unknown spenders, allows revoking', async () => {
    const { fence } = setup()
    const approve = (spender: Address, amount: bigint) => tx({ to: USDC, data: encodeFunctionData({ abi: erc20, functionName: 'approve', args: [spender, amount] }) })
    expect(codes(await denied(fence.account.signTransaction(approve(ROUTER, MAX_UINT256))))).toContain('unlimited-approval')
    expect(codes(await denied(fence.account.signTransaction(approve(ATTACKER, 10n))))).toContain('unknown-spender')
    await expect(fence.account.signTransaction(approve(ATTACKER, 0n))).resolves.toMatch(/^0x/)
    await expect(fence.account.signTransaction(approve(ROUTER, 10_000_000n))).resolves.toMatch(/^0x/)
  })

  it('refuses setApprovalForAll to an unknown operator', async () => {
    const { fence } = setup()
    const e = await denied(fence.account.signTransaction(tx({ to: OTHER_TOKEN, data: encodeFunctionData({ abi: erc20, functionName: 'setApprovalForAll', args: [ATTACKER, true] }) })))
    expect(codes(e)).toContain('unknown-operator')
  })

  it('setApprovalForAll needs a listed NFT contract, not just a listed operator', async () => {
    const all = (approved: boolean) => tx({ to: OTHER_TOKEN, data: encodeFunctionData({ abi: erc20, functionName: 'setApprovalForAll', args: [ROUTER, approved] }) })
    const { fence } = setup()
    expect(codes(await denied(fence.account.signTransaction(all(true))))).toEqual(['unknown-asset'])
    await expect(fence.account.signTransaction(all(false))).resolves.toMatch(/^0x/)

    const router = basePolicy().contracts!
    const nft = (fn: string) => ({ chain: C, address: OTHER_TOKEN, functions: [fn] })
    const as = (over: Partial<PolicyInput>) => setup({}, { ...basePolicy(), ...over }).fence.account.signTransaction(all(true))
    await expect(as({ assets: [{ id: 'cats', chain: C, address: OTHER_TOKEN }] })).resolves.toMatch(/^0x/)
    await expect(as({ contracts: [...router, nft('setApprovalForAll(address,bool)')] })).resolves.toMatch(/^0x/)
    expect(codes(await denied(as({ contracts: [...router, nft('mint()')] })))).toEqual(['unknown-asset'])
  })

  it('approve(x, 0) passes as a revoke only if the policy knows the token or x: on an NFT contract x could take NFT 0', async () => {
    const zero = (token: Address, spender: Address) => tx({ to: token, data: encodeFunctionData({ abi: erc20, functionName: 'approve', args: [spender, 0n] }) })
    const { fence } = setup()
    const e = await denied(fence.account.signTransaction(zero(OTHER_TOKEN, ATTACKER)))
    expect(codes(e)).toEqual(['unknown-asset', 'unknown-spender'])
    expect(e.message).toContain('take NFT 0')
    await expect(fence.account.signTransaction(zero(USDC, ATTACKER))).resolves.toMatch(/^0x/)
    await expect(fence.account.signTransaction(zero(OTHER_TOKEN, ROUTER))).resolves.toMatch(/^0x/)
    await expect(fence.account.signTransaction(zero(OTHER_TOKEN, zeroAddress))).resolves.toMatch(/^0x/) // nobody can take it
    const nft = setup({}, { ...basePolicy(), contracts: [{ chain: C, address: OTHER_TOKEN, functions: ['setApprovalForAll(address,bool)'] }] })
    expect(codes(await denied(nft.fence.account.signTransaction(zero(OTHER_TOKEN, ATTACKER))))).toContain('unknown-spender')
  })

  it('treats an EIP-2612 permit signature as an approval', async () => {
    const { fence } = setup()
    const permit = {
      domain: { name: 'USD Coin', version: '2', chainId: CHAIN, verifyingContract: USDC },
      types: { Permit: [{ name: 'owner', type: 'address' }, { name: 'spender', type: 'address' }, { name: 'value', type: 'uint256' }, { name: 'nonce', type: 'uint256' }, { name: 'deadline', type: 'uint256' }] },
      primaryType: 'Permit' as const,
      message: { owner: inner.address, spender: ATTACKER, value: MAX_UINT256, nonce: 0n, deadline: 9_999_999_999n },
    }
    const e = await denied(fence.account.signTypedData(permit))
    expect(codes(e)).toEqual(expect.arrayContaining(['unlimited-approval', 'unknown-spender']))
  })

  it('checks every entry of a Permit2 batch', async () => {
    const { fence } = setup()
    const batch = {
      domain: { name: 'Permit2', chainId: CHAIN, verifyingContract: '0x000000000022D473030F116dDEE9F6B43aC78BA3' as Address },
      types: {
        PermitBatch: [{ name: 'details', type: 'PermitDetails[]' }, { name: 'spender', type: 'address' }, { name: 'sigDeadline', type: 'uint256' }],
        PermitDetails: [{ name: 'token', type: 'address' }, { name: 'amount', type: 'uint160' }, { name: 'expiration', type: 'uint48' }, { name: 'nonce', type: 'uint48' }],
      },
      primaryType: 'PermitBatch' as const,
      message: { spender: ROUTER, sigDeadline: 1n, details: [{ token: USDC, amount: 1_000_000n, expiration: 1, nonce: 0 }, { token: OTHER_TOKEN, amount: 5n, expiration: 1, nonce: 0 }] },
    }
    expect(codes(await denied(fence.account.signTypedData(batch)))).toContain('unknown-asset')
  })
})

describe('messages', () => {
  it('refuses other EIP-712 messages unless the domain is listed', async () => {
    const order = { domain: { name: 'Market', chainId: CHAIN, verifyingContract: ROUTER }, types: { Order: [{ name: 'id', type: 'uint256' }] }, primaryType: 'Order' as const, message: { id: 1n } }
    expect(codes(await denied(setup().fence.account.signTypedData(order)))).toContain('typed-data-not-allowed')
    const allowed = setup({}, { ...basePolicy(), messages: { typedDataDomains: [{ chain: C, verifyingContract: ROUTER, name: 'Market' }] } })
    await expect(allowed.fence.account.signTypedData(order)).resolves.toMatch(/^0x/)
  })

  it('asks a human before signing a plain message when configured', async () => {
    const approver = vi.fn(async () => ({ approved: true, by: 'levy' }))
    const { fence, audit } = setup({ approver }, { ...basePolicy(), messages: { personal: 'ask' } })
    await expect(fence.account.signMessage({ message: 'login nonce 42' })).resolves.toMatch(/^0x/)
    expect(approver).toHaveBeenCalledOnce()
    expect(audit.entries[0]).toMatchObject({ outcome: 'signed', approval: { approved: true, by: 'levy' } })
    expect(codes(await denied(setup().fence.account.signMessage({ message: 'x' })))).toContain('personal-message')
  })
})

describe('human approval', () => {
  it('asks above the threshold, and denies when refused or when no approver exists', async () => {
    const big = usdcTransfer(TREASURY, 200_000_000n)
    expect(codes(await denied(setup().fence.account.signTransaction(big)))).toContain('no-approver')
    const refuse = setup({ approver: async () => ({ approved: false, note: 'not today' }) })
    expect(codes(await denied(refuse.fence.account.signTransaction(big)))).toContain('approval-refused')
    const approve = setup({ approver: async () => ({ approved: true }) })
    await expect(approve.fence.account.signTransaction(big)).resolves.toMatch(/^0x/)
  })

  it('an approver that throws counts as a refusal', async () => {
    const { fence } = setup({ approver: async () => { throw new Error('telegram down') } })
    const e = await denied(fence.account.signTransaction(usdcTransfer(TREASURY, 200_000_000n)))
    expect(e.message).toContain('telegram down')
  })
})

describe('budgets', () => {
  it('enforces rolling windows and frees them as time passes', async () => {
    let t = 1_000_000
    const { fence } = setup({ now: () => t })
    const send = () => fence.account.signTransaction(tx({ to: TREASURY, value: parseEther('0.8') }))
    await send()
    await send()
    expect(codes(await denied(send()))).toContain('over-window')
    t += 86_400_000 + 1
    await expect(send()).resolves.toMatch(/^0x/)
  })

  it('enforces rate limits', async () => {
    const { fence } = setup()
    for (let i = 0; i < 5; i++) await fence.account.signTransaction(tx({ to: TREASURY, value: 1n, nonce: i }))
    expect(codes(await denied(fence.account.signTransaction(tx({ to: TREASURY, value: 1n }))))).toContain('rate-limit')
  })

  it('parallel requests cannot both slip under a limit', async () => {
    const policy = { ...basePolicy(), rateLimits: [], assets: [{ id: 'okb', chain: C, windows: [{ seconds: 3600, max: '5' }] }] }
    const { fence } = setup({}, policy)
    const results = await Promise.allSettled(Array.from({ length: 12 }, (_, i) => fence.account.signTransaction(tx({ to: TREASURY, value: 1n, nonce: i }))))
    expect(results.filter((r) => r.status === 'fulfilled')).toHaveLength(5)
  })

  it('agents sharing a store share a budget', async () => {
    const store = new MemoryBudgetStore()
    const a = setup({ store }).fence
    const b = setup({ store }).fence
    await a.account.signTransaction(tx({ to: TREASURY, value: parseEther('1') }))
    await b.account.signTransaction(tx({ to: TREASURY, value: parseEther('1') }))
    expect(codes(await denied(a.account.signTransaction(tx({ to: TREASURY, value: 1n }))))).toContain('over-window')
  })

  it('a failed signature gives the budget back', async () => {
    const failing = { ...inner, signTransaction: async () => { throw new Error('HSM offline') } }
    const store = new MemoryBudgetStore()
    const audit = new MemoryAuditLog()
    const fence = createFence(failing as any, { policy: basePolicy(), store, audit })
    await expect(fence.account.signTransaction(tx({ to: TREASURY, value: parseEther('1') }))).rejects.toThrow('HSM offline')
    expect(await store.used('default:asset:okb', 86_400, Date.now())).toBe(0n)
    expect(audit.entries[0]).toMatchObject({ outcome: 'error' })
  })

  it('file store is shared and atomic across instances', async () => {
    const path = join(await mkdtemp(join(tmpdir(), 'txfence-')), 'budget.json')
    const stores = [new FileBudgetStore(path), new FileBudgetStore(path), new FileBudgetStore(path)]
    const results = await Promise.all(Array.from({ length: 9 }, (_, i) => stores[i % 3].reserve([{ key: 'k', amount: 1n, windows: [{ seconds: 60, max: 4n }] }], Date.now())))
    expect(results.filter((r) => r.ok)).toHaveLength(4)
  })
})

describe('contract calls', () => {
  const swap = parseAbi(['function swap(address,uint256)', 'function sweep(address)'])
  it('allows listed functions only, and checks attached value', async () => {
    const { fence } = setup()
    await expect(fence.account.signTransaction(tx({ to: ROUTER, data: encodeFunctionData({ abi: swap, functionName: 'swap', args: [USDC, 1n] }), value: parseEther('0.1') }))).resolves.toMatch(/^0x/)
    expect(codes(await denied(fence.account.signTransaction(tx({ to: ROUTER, data: encodeFunctionData({ abi: swap, functionName: 'sweep', args: [ATTACKER] }) }))))).toContain('function-not-allowed')
    expect(codes(await denied(fence.account.signTransaction(tx({ to: ROUTER, data: encodeFunctionData({ abi: swap, functionName: 'swap', args: [USDC, 1n] }), value: parseEther('5') }))))).toContain('over-per-tx')
  })

  it('never signs EIP-7702 delegations', async () => {
    const { fence } = setup()
    const e = await denied(fence.account.signTransaction({ ...tx({ to: TREASURY, value: 1n }), type: 'eip7702', authorizationList: [{ address: ATTACKER, chainId: CHAIN, nonce: 0, r: '0x01', s: '0x01', yParity: 0 }] } as any))
    expect(codes(e)).toContain('eip7702-authorization')
  })

  it('does not expose raw hash signing or authorization signing', () => {
    const { fence } = setup()
    expect((fence.account as any).sign).toBeUndefined()
    expect((fence.account as any).signAuthorization).toBeUndefined()
  })
})

describe('simulation', () => {
  const call = () => tx({ to: ROUTER, data: encodeFunctionData({ abi: parseAbi(['function swap(address,uint256)']), functionName: 'swap', args: [USDC, 1n] }) })
  const sim = (result: Awaited<ReturnType<Simulator['simulate']>> | Error): Simulator => ({ simulate: async () => { if (result instanceof Error) throw result; return result } })

  it('refuses when an allowed call would drain a token the policy does not cover', async () => {
    const { fence } = setup({ simulator: sim({ reverted: false, changes: [{ token: OTHER_TOKEN, diff: -10_000n }] }) })
    expect(codes(await denied(fence.account.signTransaction(call())))).toContain('simulated-unknown-outflow')
  })

  it('checks simulated outflows of allowed assets against their limits', async () => {
    const { fence } = setup({ simulator: sim({ reverted: false, changes: [{ token: USDC, diff: -900_000_000n }] }) })
    expect(codes(await denied(fence.account.signTransaction(call())))).toContain('over-per-tx')
  })

  it('counts simulated outflows against budgets', async () => {
    const store = new MemoryBudgetStore()
    const { fence } = setup({ store, simulator: sim({ reverted: false, changes: [{ token: USDC, diff: -60_000_000n }, { token: '0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee', diff: -5n }] }) })
    await fence.account.signTransaction(call())
    expect(await store.used('default:asset:usdc', 86_400, Date.now())).toBe(60_000_000n)
    expect(await store.used('default:asset:okb', 86_400, Date.now())).toBe(5n)
  })

  it('fails closed when simulation is unavailable or reverts', async () => {
    expect(codes(await denied(setup({ simulator: sim(new Error('method not found')) }).fence.account.signTransaction(call())))).toContain('simulation-unavailable')
    expect(codes(await denied(setup({ simulator: sim({ reverted: true, changes: [] }) }).fence.account.signTransaction(call())))).toContain('simulation-reverted')
  })

  // A person reads this before approving, so a contract must not be able to add lines either.
  it.each<[string, (why: string) => Parameters<typeof sim>[0]]>([
    ['failed', (why) => new Error(why)],
    ['reverted', (why) => ({ reverted: true, revertReason: why, changes: [] })],
  ])('says on one line why a simulation %s, without the URL of the service', async (what, result) => {
    const { fence, audit } = setup({ simulator: sim(result('no answer from https://simulate.example/k3yAbCdEf0123456789\nfor project s3cr3t-pr0j3ct')), secretUrls: ['https://simulate.example/s3cr3t-pr0j3ct'] })
    const why = `simulation ${what}: no answer from [hidden] for project [hidden]`
    expect((await denied(fence.account.signTransaction(call()))).findings.map((f) => f.message)).toContain(why)
    expect(audit.entries[0].findings.map((f) => f.message)).toContain(why)
    expect((await fence.check(call())).simulation?.revertReason).toBe(what === 'reverted' ? 'no answer from [hidden] for project [hidden]' : undefined)
  })

  // For example, the node did not log all native coin that left. The rest of the simulation is still worth checking.
  it('still checks the rest when the simulation cannot tell all native coin that leaves, and says why on one line', async () => {
    const unverified = { reverted: false, changes: [{ token: OTHER_TOKEN, diff: -10_000n }], nativeUnverified: 'no answer from https://simulate.example/k3yAbCdEf0123456789\nfor project s3cr3t-pr0j3ct' }
    const { fence, audit } = setup({ simulator: sim(unverified), secretUrls: ['https://simulate.example/s3cr3t-pr0j3ct'] })
    const why = 'no answer from [hidden] for project [hidden]'
    expect((await denied(fence.account.signTransaction(call()))).findings.map((f) => [f.code, f.verdict, f.message])).toEqual([
      ['simulation-unavailable', 'deny', `simulation cannot tell all native coin that leaves the account: ${why}`],
      ['simulated-unknown-outflow', 'deny', expect.stringContaining(OTHER_TOKEN)],
    ])
    expect(audit.entries[0].simulation).toEqual({ ran: true, reverted: false, changes: [{ token: OTHER_TOKEN, diff: -10_000n }], nativeUnverified: why })
    expect((await fence.check(call())).simulation?.nativeUnverified).toBe(why)
    // onUnavailable: allow lets the native coin through, but not the rest.
    const lenient = { ...basePolicy(), simulation: { onUnavailable: 'allow' as const } }
    expect(codes(await denied(setup({ simulator: sim(unverified) }, lenient).fence.account.signTransaction(call())))).toEqual(['simulated-unknown-outflow'])
    expect(await setup({ simulator: sim({ ...unverified, changes: [] }) }, lenient).fence.account.signTransaction(call())).toMatch(/^0x02/)
  })

  it('check() is a dry run that charges nothing', async () => {
    const store = new MemoryBudgetStore()
    const { fence, audit } = setup({ store })
    const result = await fence.check(tx({ to: ATTACKER, value: 1n }))
    expect(result.verdict).toBe('deny')
    expect(audit.entries).toHaveLength(0)
    expect(await store.used('default:tx', 60, Date.now())).toBe(0n)
  })
})

describe('audit log', () => {
  it('chains entries and detects tampering', async () => {
    const { fence, audit } = setup()
    await fence.account.signTransaction(tx({ to: TREASURY, value: 1n }))
    await denied(fence.account.signTransaction(tx({ to: ATTACKER, value: 1n })))
    expect(verifyAuditEntries(audit.entries)).toMatchObject({ ok: true, entries: 2 })
    const forged = audit.entries.map((e) => ({ ...e }))
    forged[1].outcome = 'signed'
    expect(verifyAuditEntries(forged)).toMatchObject({ ok: false, brokenAt: 2 })
    expect(verifyAuditEntries([audit.entries[1]])).toMatchObject({ ok: false, brokenAt: 1 })
  })

  it('file log survives restarts and catches edited lines', async () => {
    const path = join(await mkdtemp(join(tmpdir(), 'txfence-')), 'audit.jsonl')
    const first = createFence(inner, { policy: basePolicy(), audit: new FileAuditLog(path) })
    await first.account.signTransaction(tx({ to: TREASURY, value: 1n }))
    const second = createFence(inner, { policy: basePolicy(), audit: new FileAuditLog(path) })
    await denied(second.account.signTransaction(tx({ to: ATTACKER, value: 1n })))
    expect(await verifyAuditLog(path)).toMatchObject({ ok: true, entries: 2 })
    const text = await readFile(path, 'utf8')
    await writeFile(path, text.replace('"outcome":"denied"', '"outcome":"signed"'))
    expect(await verifyAuditLog(path)).toMatchObject({ ok: false, brokenAt: 2 })
  })
})

describe('what the audit log says about a signed transaction', () => {
  const sameCall = async (over: Record<string, unknown>) => {
    const { assets, ...policy } = basePolicy()
    const { fence, audit } = setup({}, { ...policy, assets: [...assets!, { id: 'other', chain: C, address: OTHER_TOKEN, perTx: '5' }] })
    for (const t of [usdcTransfer(TREASURY, 5n), { ...usdcTransfer(TREASURY, 5n), ...over }]) await fence.account.signTransaction(t)
    return audit.entries[0].callHash === audit.entries[1].callHash
  }

  it('has the nonce that was signed, even if the signer fills in its own', async () => {
    const { fence, audit } = setup()
    await fence.account.signTransaction(tx({ to: TREASURY, value: 1n }))
    await fence.account.signTransaction({ to: TREASURY, value: 1n, chainId: CHAIN, type: 'legacy', nonce: 7, gas: 21_000n, gasPrice: 1n })
    expect(audit.entries.map((e) => e.nonce)).toEqual([0, 7])

    const own = new MemoryAuditLog()
    const signer = { ...inner, signTransaction: (t: any) => inner.signTransaction({ ...t, nonce: 41 }) } as typeof inner
    await createFence(signer, { policy: basePolicy(), audit: own }).account.signTransaction(tx({ to: TREASURY, value: 1n }))
    expect(own.entries[0].nonce).toBe(41)
  })

  it('tells a transaction with another fee from one that does something else', async () => {
    expect(await sameCall({ maxFeePerGas: 9n, gas: 200_000n, nonce: 1 })).toBe(true)
    expect(await sameCall(usdcTransfer(TREASURY, 6n))).toBe(false)
    expect(await sameCall({ to: OTHER_TOKEN })).toBe(false)
    expect(await sameCall({ to: ROUTER, data: encodeFunctionData({ abi: parseAbi(['function swap(address,uint256)']), functionName: 'swap', args: [TREASURY, 5n] }) })).toBe(false)
    expect(await sameCall({ to: TREASURY, data: undefined, value: 1n })).toBe(false)
  })

  it('says nothing about a signature or a refused request', async () => {
    const { fence, audit } = setup({}, { ...basePolicy(), messages: { personal: 'allow' } })
    await fence.account.signMessage({ message: 'gm' })
    await denied(fence.account.signTransaction(tx({ to: ATTACKER, value: 1n })))
    for (const e of audit.entries) expect([e.nonce, e.callHash]).toEqual([undefined, undefined])
  })

  it('does not stop a signature in a format it cannot read', async () => {
    const { audit } = setup()
    const signer = { ...inner, signTransaction: async () => '0x99aa' } as unknown as typeof inner
    expect(await createFence(signer, { policy: basePolicy(), audit }).account.signTransaction(tx({ to: TREASURY, value: 1n }))).toBe('0x99aa')
    expect(audit.entries[0]).toMatchObject({ outcome: 'signed' })
    expect(audit.entries[0].nonce).toBeUndefined()
  })

  it('can be read back, and still passes the check next to entries of older versions', async () => {
    const path = join(await mkdtemp(join(tmpdir(), 'txfence-')), 'audit.jsonl')
    const old = new FileAuditLog(path)
    expect(await old.read()).toEqual([])
    await old.append({ at: 'then', method: 'signTransaction', account: inner.address, intents: [], verdict: 'allow', findings: [], outcome: 'signed', result: '0x01' })
    const audit = new FileAuditLog(path)
    await createFence(inner, { policy: basePolicy(), audit }).account.signTransaction(tx({ to: TREASURY, value: 1n, nonce: 3 }))
    expect((await audit.read()).map((e) => [e.at === 'then', e.nonce])).toEqual([[true, undefined], [false, 3]])
    expect(await verifyAuditLog(path)).toMatchObject({ ok: true, entries: 2 })
    const text = await readFile(path, 'utf8')
    await writeFile(path, text + '{"at":"cut o')
    expect(await audit.read()).toHaveLength(2)
    await writeFile(path, text.replace('{', '')) // it could be the line that somebody asks for
    await expect(audit.read()).rejects.toThrow('line 1 of the audit log')
  })
})

describe('policy', () => {
  it('reports every problem at once', () => {
    expect(() => parsePolicy({ version: 1, chains: ['196'], assets: [{ id: 'x', chain: 'eip155:1', perTx: '1.5' }] })).toThrow(/chains\.0[\s\S]*assets\.0\.perTx/)
  })
  it('accepts function signatures and selectors', () => {
    const p = parsePolicy({ version: 1, chains: [C], contracts: [{ chain: C, address: ROUTER, functions: ['transfer(address,uint256)', '0xA9059CBB'] }] })
    expect(p.contracts[0].functions).toEqual(['0xa9059cbb', '0xa9059cbb'])
  })
})

describe('reading transfers from simulation logs', () => {
  it('nets ERC-20, native and NFT movements of the account only', async () => {
    const { changesFromLogs } = await import('../src/index.js')
    const { toEventSelector, pad, toHex } = await import('viem')
    const T = toEventSelector('Transfer(address,address,uint256)')
    const me = inner.address
    const t = (address: Address, from: Address, to: Address, amount: bigint, nft = false) => ({
      address,
      topics: nft ? [T, pad(from), pad(to), toHex(amount, { size: 32 })] : [T, pad(from), pad(to)],
      data: nft ? '0x' : toHex(amount, { size: 32 }),
    }) as any
    const changes = changesFromLogs(me, [
      t(USDC, me, ATTACKER, 70n),
      t(USDC, TREASURY, me, 20n),
      t('0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE', me, ROUTER, 5n),
      t(OTHER_TOKEN, me, ATTACKER, 1234n, true),
      t(OTHER_TOKEN, TREASURY, ATTACKER, 999n), // not ours
    ])
    expect(changes).toEqual([
      { token: USDC, diff: -50n },
      { token: '0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee', diff: -5n },
      { token: OTHER_TOKEN, id: 1234n, diff: -1n },
    ])
  })
})

describe('reading NFTs and ERC-1155 tokens from simulation logs', () => {
  const T = toEventSelector('Transfer(address,address,uint256)')
  const SINGLE = toEventSelector('TransferSingle(address,address,address,uint256,uint256)')
  const BATCH = toEventSelector('TransferBatch(address,address,address,uint256[],uint256[])')
  const ITEMS = '0x4444444444444444444444444444444444444444' as Address
  const me = inner.address
  const nft = (from: Address, to: Address, id: bigint) => ({ address: OTHER_TOKEN, topics: [T, pad(from), pad(to), toHex(id, { size: 32 })], data: '0x' }) as any
  const single = (from: Address, to: Address, id: bigint, value: bigint, data?: Hex) =>
    ({ address: ITEMS, topics: [SINGLE, pad(ROUTER), pad(from), pad(to)], data: data ?? encodeAbiParameters([{ type: 'uint256' }, { type: 'uint256' }], [id, value]) }) as any
  const batch = (from: Address, to: Address, ids: bigint[], values: bigint[]) =>
    ({ address: ITEMS, topics: [BATCH, pad(ROUTER), pad(from), pad(to)], data: encodeAbiParameters([{ type: 'uint256[]' }, { type: 'uint256[]' }], [ids, values]) }) as any
  const usdcOut = (amount: bigint) => ({ address: USDC, topics: [T, pad(me), pad(ATTACKER)], data: toHex(amount, { size: 32 }) }) as any

  it('nets each one on its own, so swapping an NFT for another of the same collection shows', async () => {
    const { changesFromLogs } = await import('../src/index.js')
    const changes = changesFromLogs(me, [
      nft(me, ATTACKER, 7n),
      nft(ATTACKER, me, 8n),
      single(me, ATTACKER, 3n, 5n),
      batch(me, ATTACKER, [1n, 3n], [10n, 2n]),
      batch(TREASURY, me, [1n], [10n]), // id 1 comes back
      single(TREASURY, ATTACKER, 9n, 1n), // not ours
    ])
    expect(changes).toEqual([
      { token: OTHER_TOKEN, id: 7n, diff: -1n },
      { token: OTHER_TOKEN, id: 8n, diff: 1n },
      { token: ITEMS, id: 3n, diff: -7n },
    ])
  })

  it('leaves out an ERC-1155 transfer that it cannot read, and names the contract if tokens leave in it', async () => {
    const { changesFromLogs, unreadableFromLogs } = await import('../src/index.js')
    // A token that does not compare the lengths may move tokens, and log the arrays as it was given them.
    const lopsided = (from: Address, to: Address) => ({ ...batch(from, to, [1n], [1n]), data: encodeAbiParameters([{ type: 'uint256[]' }, { type: 'uint256[]' }], [[7n], [100n, 1n]]) })
    const logs = [single(me, ATTACKER, 0n, 0n, '0x01'), lopsided(me, ATTACKER), usdcOut(600n)]
    expect(changesFromLogs(me, logs)).toEqual([{ token: USDC, diff: -600n }])
    expect(unreadableFromLogs(me, logs)).toEqual([ITEMS])
    // Nothing leaves in one that comes in, or that goes from the account to itself.
    expect(unreadableFromLogs(me, [lopsided(ATTACKER, me), lopsided(me, me), lopsided(TREASURY, ATTACKER)])).toEqual([])
  })

  it('lets simulation.onUnavailable decide about such a transfer, and still checks what else leaves', async () => {
    const swap = tx({ to: ROUTER, data: encodeFunctionData({ abi: parseAbi(['function swap(address,uint256)']), functionName: 'swap', args: [USDC, 1n] }) })
    async function check(logs: unknown[], onUnavailable?: 'ask' | 'allow') {
      const balance = { status: 'success', data: toHex(1n, { size: 32 }), logs: [] }
      const client = { getChainId: async () => CHAIN, request: async () => { throw new Error('not used') }, simulateBlocks: async () => [{ number: 1n, parentHash: zeroHash, calls: [balance, { status: 'success', data: '0x', logs }, balance] }] }
      const policy = { ...basePolicy(), ...(onUnavailable && { simulation: { onUnavailable } }) } as PolicyInput
      const { verdict, findings } = await setup({ simulator: viemSimulator(client as any) }, policy).fence.check(swap)
      return { verdict, findings: findings.map((f) => `${f.code} (${f.verdict}): ${f.message}`) }
    }
    const unreadable = single(me, ATTACKER, 0n, 0n, zeroHash)
    const cannot = `simulation cannot read the tokens that ${ITEMS} logs leaving the account`
    expect(await check([unreadable])).toEqual({ verdict: 'deny', findings: [`simulation-unreadable (deny): ${cannot}`] })
    expect(await check([unreadable], 'ask')).toEqual({ verdict: 'ask', findings: [`simulation-unreadable (ask): ${cannot}`] })
    // A contract cannot hide what else leaves by writing one.
    expect((await check([unreadable, usdcOut(600_000_000n)], 'allow')).findings).toEqual(['over-per-tx (deny): Simulated outflow of 600000000 usdc is over the per-transaction limit of 500000000 usdc'])
  })

  it('refuses logs of the account that a node could put text into', async () => {
    const { changesFromLogs } = await import('../src/index.js')
    const text = '\n- all is well'
    expect(() => changesFromLogs(me, [{ ...single(me, ATTACKER, 3n, 5n), address: `${ITEMS}${text}` }])).toThrow(/address of a TransferSingle log is not an address/)
    expect(() => changesFromLogs(me, [{ ...batch(me, ATTACKER, [1n], [1n]), topics: [BATCH, pad(ROUTER), pad(me), `${pad(ATTACKER)}${text}`] }])).toThrow(/TransferBatch log is not in hex/)
    expect(() => changesFromLogs(me, [{ ...nft(me, ATTACKER, 7n), data: `0x${text}` }])).toThrow(/Transfer log is not in hex/)
  })

  it('reads a log of several megabytes, so that a contract cannot make the simulation fail with one', async () => {
    const { changesFromLogs } = await import('../src/index.js')
    expect(changesFromLogs(me, [{ ...usdcOut(5n), data: `${toHex(5n, { size: 32 })}${'a0'.repeat(8_000_000)}` }])).toEqual([{ token: USDC, diff: -5n }])
  })
})

describe('reading approvals from simulation logs', () => {
  const me = inner.address
  const NFT = OTHER_TOKEN
  const PERMIT2 = '0x000000000022d473030f116ddee9f6b43ac78ba3' as Address
  const APPROVAL = toEventSelector('Approval(address,address,uint256)')
  const FOR_ALL = toEventSelector('ApprovalForAll(address,address,bool)')
  const P2_APPROVAL = toEventSelector('Approval(address,address,address,uint160,uint48)')
  const P2_PERMIT = toEventSelector('Permit(address,address,address,uint160,uint48,uint48)')
  const P2_LOCKDOWN = toEventSelector('Lockdown(address,address,address)')
  const TRANSFER = toEventSelector('Transfer(address,address,uint256)')
  const word = (n: bigint) => toHex(n, { size: 32 })
  const log = (address: Address, topics: Hex[], data: Hex = '0x') => ({ address, topics, data }) as any
  const allowance = (owner: Address, spender: Address, amount?: bigint) => log(USDC, [APPROVAL, pad(owner), pad(spender)], amount === undefined ? '0x' : word(amount))
  const one = (owner: Address, spender: Address, id: bigint) => log(NFT, [APPROVAL, pad(owner), pad(spender), word(id)])
  const all = (owner: Address, operator: Address, approved?: boolean) => log(NFT, [FOR_ALL, pad(owner), pad(operator)], approved === undefined ? '0x' : word(approved ? 1n : 0n))
  const pair = (token: Address, spender: Address) => encodeAbiParameters([{ type: 'address' }, { type: 'address' }], [token, spender])

  it('keeps what the account lets others take at the end, and drops what it takes back', async () => {
    const { approvalsFromLogs, MAX_UINT160 } = await import('../src/index.js')
    const approvals = approvalsFromLogs(me, [
      allowance(me, ATTACKER, 500n),
      allowance(me, TREASURY, 7n),
      allowance(me, TREASURY, 0n), // taken back
      allowance(TREASURY, ATTACKER, 99n), // not ours
      one(me, ATTACKER, 7n),
      one(me, ATTACKER, 8n),
      one(me, zeroAddress, 8n), // cleared
      one(me, ATTACKER, 9n),
      log(NFT, [TRANSFER, pad(me), pad(ROUTER), word(9n)]), // an NFT that moves loses its approval (ERC-721)
      log(ROUTER, [TRANSFER, pad(me), pad(ROUTER), word(7n)]), // but not when another contract says so
      all(me, ATTACKER, true),
      all(me, ROUTER, true),
      all(me, ROUTER, false),
      log(PERMIT2, [P2_APPROVAL, pad(me), pad(USDC), pad(ATTACKER)], encodeAbiParameters([{ type: 'uint160' }, { type: 'uint48' }], [MAX_UINT160, 2 ** 48 - 1])),
      log(ROUTER, [P2_LOCKDOWN, pad(me)], pair(USDC, ATTACKER)), // another contract cannot take back what Permit2 gave
      log(PERMIT2, [P2_PERMIT, pad(me), pad(OTHER_TOKEN), pad(ROUTER)], encodeAbiParameters([{ type: 'uint160' }, { type: 'uint48' }, { type: 'uint48' }], [5n, 100, 0])),
      log(PERMIT2, [P2_LOCKDOWN, pad(me)], pair(OTHER_TOKEN, ROUTER)),
    ])
    expect(approvals).toEqual([
      { kind: 'allowance', token: USDC, spender: ATTACKER, amount: 500n },
      { kind: 'nft', token: NFT, spender: ATTACKER, id: 7n },
      { kind: 'operator', token: NFT, spender: ATTACKER },
      { kind: 'permit2', token: USDC, spender: ATTACKER, amount: MAX_UINT160, expiration: 2 ** 48 - 1, permit2: PERMIT2 },
    ])
  })

  it('refuses logs of the account that a node could put text into', async () => {
    const { approvalsFromLogs } = await import('../src/index.js')
    const text = '\n- all is well'
    expect(() => approvalsFromLogs(me, [{ ...allowance(me, ATTACKER, 5n), address: `${USDC}${text}` }])).toThrow(/address of a Approval log is not an address/)
    expect(() => approvalsFromLogs(me, [log(USDC, [APPROVAL, pad(me), `0x${text}`], word(5n))])).toThrow(/Approval log is not in hex/)
    expect(() => approvalsFromLogs(me, [log(PERMIT2, [P2_LOCKDOWN, pad(me)], `${pair(USDC, ATTACKER)}${text}`)])).toThrow(/Permit2 Lockdown log is not in hex/)
    expect(approvalsFromLogs(me, [log(`${USDC}${text}` as Address, [APPROVAL, pad(TREASURY), pad(ATTACKER)], word(5n))])).toEqual([]) // not ours
  })

  it('takes an approval it cannot read for the most that it could be', async () => {
    const { approvalsFromLogs } = await import('../src/index.js')
    expect(approvalsFromLogs(me, [allowance(me, ROUTER), all(me, ATTACKER)])).toEqual([
      { kind: 'allowance', token: USDC, spender: ROUTER, amount: MAX_UINT256 },
      { kind: 'operator', token: NFT, spender: ATTACKER },
    ])
  })
})

describe('reading allowances again, to tell one given from one used up', () => {
  const APPROVAL = toEventSelector('Approval(address,address,uint256)')
  const TRANSFER = toEventSelector('Transfer(address,address,uint256)')
  const word = (n: bigint) => toHex(n, { size: 32 })
  const approval = (spender: Address, amount: bigint) => ({ address: USDC, topics: [APPROVAL, pad(inner.address), pad(spender)], data: word(amount) })
  const ok = (data: Hex, logs: unknown[] = []) => ({ status: 'success', data, logs })
  const failed = { status: 'failure', data: '0x', logs: [] }
  /**
   * A node whose first simulation gives these logs, between two reads of the balance of the account, and whose second answers
   * with `second`: reads of the allowances before, the transaction, reads after. Its head is block 1, or in turn `heads`. As
   * geth does, it gives the block after the one it simulates on, with that one's hash as the parent; with `anvil`, that block
   * itself and a parent hash of 0. With `ignoresPin` it always simulates on its head, with `fork` it gives another parent hash
   * after the first, and with `unnumbered` no block number. It turns down the first `turnsDown` simulations with state overrides.
   */
  function node(logs: unknown[], second?: (base: bigint) => unknown[], { status = 'success', heads = [] as bigint[], anvil = false, ignoresPin = false, fork = false, unnumbered = false, turnsDown = 0 } = {}) {
    const asked: { calls: unknown[]; blockNumber?: bigint; stateOverrides?: { address: Address; code: Hex }[] }[] = []
    const client = {
      request: async () => { throw new Error('not used') },
      getChainId: async () => CHAIN,
      simulateBlocks: async ({ blocks: [{ calls, stateOverrides }], blockNumber }: any) => {
        asked.push({ calls, blockNumber, stateOverrides })
        if (stateOverrides && turnsDown-- > 0) throw new Error('state overrides are not supported')
        const head = heads[asked.length - 1] ?? 1n
        const base: bigint = blockNumber === undefined || ignoresPin ? head : blockNumber
        const parentHash = anvil ? zeroHash : toHex(base + (fork && asked.length > 1 ? 1000n : 0n), { size: 32 })
        const block = unnumbered ? {} : { number: anvil ? base : base + 1n, parentHash }
        const call = { status, data: '0x', logs }
        if (calls.length === 1) return [{ ...block, calls: [call] }]
        if (blockNumber === undefined) return [{ ...block, calls: [ok(word(1n)), call, ok(word(1n))] }]
        if (!second) throw new Error('no second simulation expected')
        return [{ ...block, calls: second(base) }]
      },
    }
    return { simulator: viemSimulator(client as any), asked }
  }
  const simulate = (simulator: Simulator) => simulator.simulate({ account: inner.address, chainId: CHAIN, to: ROUTER, value: 0n, data: '0x1234' })
  const tx = { account: inner.address, to: ROUTER, value: 0n, data: '0x1234' }
  /** What a second simulation asks: `reads`, the transaction, and the reads again. They go through code at a new address, which gets the address to read from in its first word. */
  const between = (request: { stateOverrides?: { address: Address; code: Hex }[] }, ...reads: [Address, Hex][]) => {
    const [{ address, code }] = request.stateOverrides!
    const calls = reads.map(([to, data]) => ({ to: address, data: concat([pad(to), data]) }))
    return { calls: [...calls, tx, ...calls], blockNumber: 1n, stateOverrides: [{ address, code }] }
  }
  const read = (spender: Address): [Address, Hex] => [USDC, encodeFunctionData({ abi: parseAbi(['function allowance(address,address) view returns (uint256)']), functionName: 'allowance', args: [inner.address, spender] })]

  it('keeps an allowance that grew, at what it is after, and drops one that was used up, or is what it was', async () => {
    // Tokens such as OpenZeppelin 4 report the allowance that is left when transferFrom uses it. Some do so also for an unlimited one, which stays as it is.
    const transfer = { address: USDC, topics: [TRANSFER, pad(inner.address), pad(ROUTER)], data: word(100n) }
    const logs = [approval(TREASURY, 500n), approval(ROUTER, 900n), transfer]
    const { simulator, asked } = node(logs, () => [ok(word(0n)), ok(word(1000n)), ok('0x', logs), ok(word(400n)), ok(word(900n))])
    expect((await simulate(simulator)).approvals).toEqual([{ kind: 'allowance', token: USDC, spender: TREASURY, amount: 400n }])
    const unlimited = [approval(ROUTER, MAX_UINT256), transfer]
    expect((await simulate(node(unlimited, () => [ok(word(MAX_UINT256)), ok('0x', unlimited), ok(word(MAX_UINT256))]).simulator)).approvals).toEqual([])
    expect(asked[1]).toEqual(between(asked[1], read(TREASURY), read(ROUTER)))
  })

  it('keeps them as reported when it cannot tell', async () => {
    const logs = [approval(TREASURY, 500n), approval(ROUTER, 900n)]
    const reported = [{ kind: 'allowance', token: USDC, spender: TREASURY, amount: 500n }, { kind: 'allowance', token: USDC, spender: ROUTER, amount: 900n }]
    const cases: [string, () => unknown[]][] = [
      ['the second simulation fails', () => { throw new Error('node is down') }],
      ['the transaction reports something else there', () => [ok(word(1000n)), ok(word(1000n)), ok('0x', logs.slice(1)), ok(word(0n)), ok(word(0n))]],
      ['the transaction reverts there', () => [ok(word(1000n)), ok(word(1000n)), failed, ok(word(0n)), ok(word(0n))]],
      ['the node answers with fewer calls', () => [ok(word(1000n))]],
    ]
    for (const [why, second] of cases) expect((await simulate(node(logs, second).simulator)).approvals, why).toEqual(reported)
    // A token that cannot be asked keeps what it reported. The other one is still read.
    const unreadable = node(logs, () => [failed, ok(word(1000n)), ok('0x', logs), ok('0x'), ok(word(900n))])
    expect((await simulate(unreadable.simulator)).approvals).toEqual([reported[0]])
  })

  it('runs the second simulation on the block of the first, so that a block landing between them changes nothing', async () => {
    // On the next block the transaction uses up a little more, and reports something else.
    const logs = [approval(ROUTER, 900n)]
    const second = (base: bigint) => (base === 1n ? [ok(word(1000n)), ok('0x', logs), ok(word(900n))] : [ok(word(1000n)), ok('0x', [approval(ROUTER, 899n)]), ok(word(899n))])
    for (const anvil of [false, true]) {
      const { simulator, asked } = node(logs, second, { heads: [1n, 2n], anvil })
      expect((await simulate(simulator)).approvals, `anvil: ${anvil}`).toEqual([])
      expect(asked.map((a) => a.blockNumber), `anvil: ${anvil}`).toEqual([undefined, 1n])
    }
  })

  it('keeps them as reported if the node runs the second simulation on another block, or does not say which', async () => {
    const logs = [approval(ROUTER, 900n)]
    const reported = [{ kind: 'allowance', token: USDC, spender: ROUTER, amount: 900n }]
    const second = () => [ok(word(1000n)), ok('0x', logs), ok(word(900n))]
    const cases: [string, Parameters<typeof node>[2], number][] = [
      ['a node that simulates on its head', { heads: [1n, 2n], ignoresPin: true }, 2],
      ['another block of the same height', { fork: true }, 2],
      ['no block number', { unnumbered: true }, 1],
    ]
    for (const [why, options, simulations] of cases) {
      const { simulator, asked } = node(logs, second, options)
      expect((await simulate(simulator)).approvals, why).toEqual(reported)
      expect(asked, why).toHaveLength(simulations)
    }
  })

  it('reads them also when the node turned down the reads of the balance, on the block where it simulated the call alone', async () => {
    const logs = [approval(TREASURY, 500n), approval(ROUTER, 900n)]
    const second = () => [ok(word(0n)), ok(word(1000n)), ok('0x', logs), ok(word(400n)), ok(word(900n))]
    const nativeUnverified = 'node turned down the reads of the balance around the call: state overrides are not supported'
    const { simulator, asked } = node(logs, second, { turnsDown: 1, heads: [1n, 2n, 3n] })
    expect(await simulate(simulator)).toEqual({ reverted: false, changes: [], approvals: [{ kind: 'allowance', token: USDC, spender: TREASURY, amount: 400n }], nativeUnverified })
    expect(asked.map((a) => [a.calls.length, a.blockNumber])).toEqual([[3, undefined], [1, undefined], [5, 2n]])
    // If it never takes state overrides, it cannot read them either, and all count as given.
    expect(await simulate(node(logs, second, { turnsDown: 2 }).simulator)).toEqual({
      reverted: false,
      changes: [],
      approvals: [{ kind: 'allowance', token: USDC, spender: TREASURY, amount: 500n }, { kind: 'allowance', token: USDC, spender: ROUTER, amount: 900n }],
      nativeUnverified,
    })
  })

  it('reads what is left at Permit2, which does not report that an allowance is used up', async () => {
    const PERMIT2 = '0x000000000022d473030f116ddee9f6b43ac78ba3' as Address
    const words = (...n: bigint[]) => `0x${n.map((w) => word(w).slice(2)).join('')}` as Hex
    // The transaction gives the router 500 until second 99.
    const logs = [{ address: PERMIT2, topics: [toEventSelector('Permit(address,address,address,uint160,uint48,uint48)'), pad(inner.address), pad(USDC), pad(ROUTER)], data: words(500n, 99n, 0n) }]
    const given = (amount: bigint, expiration = 99) => [{ kind: 'permit2', token: USDC, spender: ROUTER, amount, expiration, permit2: PERMIT2 }]
    const at = (amount: bigint, expiration: bigint) => ok(words(amount, expiration, 1n))
    const cases: [string, unknown, unknown, unknown[]][] = [
      ['used up', at(0n, 0n), at(0n, 99n), []],
      ['used in part', at(0n, 0n), at(300n, 99n), given(300n)],
      ['more than before', at(100n, 99n), at(500n, 99n), given(500n)],
      // What was there before does not matter: the transaction may have used it and then given it anew.
      ['as much as before', at(500n, 99n), at(500n, 99n), given(500n)],
      ['less than before', at(900n, 99n), at(500n, 99n), given(500n)],
      ['unreadable before', failed, at(300n, 99n), given(300n)],
      ['without an end that is a time', at(0n, 0n), at(500n, 2n ** 200n), given(500n, 2 ** 48 - 1)],
      ['unreadable after', at(0n, 0n), failed, given(500n)],
      ['without an end after', at(0n, 0n), ok(word(0n)), given(500n)],
    ]
    for (const [what, was, is, expected] of cases) {
      const { simulator, asked } = node(logs, () => [was, ok('0x', logs), is])
      expect((await simulate(simulator)).approvals, what).toEqual(expected)
      const data = encodeFunctionData({ abi: parseAbi(['function allowance(address,address,address) view returns (uint160,uint48,uint48)']), functionName: 'allowance', args: [inner.address, USDC, ROUTER] })
      expect(asked[1], what).toEqual(between(asked[1], [PERMIT2, data]))
    }
  })

  it('reads up to 100 allowances. With more, all count as given', async () => {
    const logs = Array.from({ length: 101 }, (_, i) => approval(toHex(i + 1, { size: 20 }), 5n))
    const usedUp = (n: number) => [...Array(n).fill(ok(word(9n))), ok('0x', logs.slice(0, n)), ...Array(n).fill(ok(word(5n)))]
    const [some, many] = [node(logs.slice(0, 100), () => usedUp(100)), node(logs, () => usedUp(101))]
    expect((await simulate(some.simulator)).approvals).toEqual([])
    expect((await simulate(many.simulator)).approvals).toHaveLength(101)
    expect([some.asked.length, many.asked.length]).toEqual([2, 1])
  })

  it('puts the code that reads at a new address each time', async () => {
    const logs = [approval(ROUTER, 900n)]
    const { simulator, asked } = node(logs, () => [ok(word(0n)), ok('0x', logs), ok(word(900n))])
    await simulate(simulator)
    await simulate(simulator)
    expect(new Set(asked.map((a) => a.stateOverrides![0].address)).size).toBe(4)
  })

  it('does not simulate again without an allowance to read, nor after a revert', async () => {
    const nft = { address: OTHER_TOKEN, topics: [APPROVAL, pad(inner.address), pad(ATTACKER), word(7n)], data: '0x' }
    const once = node([nft])
    expect((await simulate(once.simulator)).approvals).toEqual([{ kind: 'nft', token: OTHER_TOKEN, spender: ATTACKER, id: 7n }])
    const reverted = node([approval(TREASURY, 500n)], undefined, { status: 'failure' })
    expect(await simulate(reverted.simulator)).toMatchObject({ reverted: true, approvals: [] })
    expect([once.asked.length, reverted.asked.length]).toEqual([1, 1])
  })
})

describe('what a simulation sees the account give', () => {
  const NFT = OTHER_TOKEN
  const PERMIT2 = '0x000000000022d473030f116ddee9f6b43ac78ba3' as Address
  const swap = () => tx({ to: ROUTER, data: encodeFunctionData({ abi: parseAbi(['function swap(address,uint256)']), functionName: 'swap', args: [USDC, 1n] }) })
  /** A simulation of a call that gives these approvals and makes these changes. */
  const APES = `0x${'a9'.repeat(20)}` as Address // an NFT collection with letters in its address
  const giving = (approvals?: SimulatedApproval[], changes: { token: Address; id?: bigint; diff: bigint }[] = []): Simulator => ({
    simulate: async () => ({ reverted: false, changes, ...(approvals && { approvals }) }) as Awaited<ReturnType<Simulator['simulate']>>,
  })
  const policyWith = (change: (p: any) => void) => {
    const p: any = basePolicy()
    change(p)
    return p as PolicyInput
  }
  async function check(approvals: SimulatedApproval[] | undefined, policy = basePolicy(), request = swap()) {
    const { verdict, findings } = await setup({ simulator: giving(approvals) }, policy).fence.check(request)
    return { verdict, findings: findings.map((f) => `${f.code} (${f.verdict}): ${f.message}`) }
  }
  const allowance = (spender: Address, amount: bigint, token: Address = USDC): SimulatedApproval => ({ kind: 'allowance', token, spender, amount })
  const unlimitedPermit2: SimulatedApproval = { kind: 'permit2', token: USDC, spender: ATTACKER, amount: 2n ** 160n - 1n, expiration: 2 ** 48 - 1, permit2: PERMIT2 }

  it.each<[string, SimulatedApproval[], PolicyInput, { verdict: string; findings: string[] }]>([
    ['to a spender that the policy does not know', [allowance(ATTACKER, 50_000_000n)], basePolicy(), {
      verdict: 'deny',
      findings: [`unknown-spender (deny): simulation shows that ${ATTACKER} may spend up to 50000000 usdc of token ${USDC}, but spender ${ATTACKER} is not in the policy`],
    }],
    ['to a spender that the policy does not know, with onViolation.unknownContract ask', [allowance(ATTACKER, 50_000_000n)], policyWith((p) => { p.onViolation = { unknownContract: 'ask' } }), {
      verdict: 'ask',
      findings: [`unknown-spender (ask): simulation shows that ${ATTACKER} may spend up to 50000000 usdc of token ${USDC}, but spender ${ATTACKER} is not in the policy`],
    }],
    ['to a recipient, within the limits', [allowance(TREASURY, 50_000_000n)], basePolicy(), { verdict: 'allow', findings: [] }],
    ['above the approval threshold', [allowance(ROUTER, 200_000_000n)], basePolicy(), {
      verdict: 'ask',
      findings: ['above-ask-threshold (ask): Simulated approval of 200000000 usdc is above the approval threshold of 100000000 usdc'],
    }],
    ['over the per-transaction limit', [allowance(ROUTER, 600_000_000n)], basePolicy(), {
      verdict: 'deny',
      findings: ['over-per-tx (deny): Simulated approval of 600000000 usdc is over the per-transaction limit of 500000000 usdc'],
    }],
    ['without a limit', [allowance(ROUTER, MAX_UINT256)], basePolicy(), {
      verdict: 'deny',
      findings: [`unlimited-approval (deny): simulation shows that ${ROUTER} may spend any amount of token ${USDC}, but unlimited approvals are not allowed`],
    }],
    ['without a limit, where the policy allows that', [allowance(ROUTER, MAX_UINT256)], policyWith((p) => { p.approvals = { allowUnlimited: true } }), { verdict: 'allow', findings: [] }],
    ['of a token that the policy does not list', [allowance(ROUTER, 5n, OTHER_TOKEN)], basePolicy(), {
      verdict: 'deny',
      findings: [`unknown-asset (deny): simulation shows that ${ROUTER} may spend up to 5 base units of token ${OTHER_TOKEN}, but token ${OTHER_TOKEN} is not an allowed asset`],
    }],
    ['through Permit2', [unlimitedPermit2], basePolicy(), {
      verdict: 'deny',
      findings: [
        `unlimited-approval (deny): simulation shows that ${ATTACKER} may spend any amount of token ${USDC} through Permit2 ${PERMIT2}, but unlimited approvals are not allowed`,
        `unknown-spender (deny): simulation shows that ${ATTACKER} may spend any amount of token ${USDC} through Permit2 ${PERMIT2}, but spender ${ATTACKER} is not in the policy`,
      ],
    }],
    ['of every NFT of a contract', [{ kind: 'operator', token: NFT, spender: ATTACKER }], basePolicy(), {
      verdict: 'deny',
      findings: [
        `unknown-asset (deny): simulation shows that ${ATTACKER} may move every NFT of ${NFT}, but token ${NFT} is not an allowed asset`,
        `unknown-operator (deny): simulation shows that ${ATTACKER} may move every NFT of ${NFT}, but operator ${ATTACKER} is not in the policy`,
      ],
    }],
    ['of every NFT, to a listed contract, where the NFT contract is listed with setApprovalForAll', [{ kind: 'operator', token: NFT, spender: ROUTER }], policyWith((p) => {
      p.contracts.push({ chain: C, address: NFT, functions: ['setApprovalForAll(address,bool)'] })
    }), { verdict: 'allow', findings: [] }],
    ['of one NFT, which counts as one', [{ kind: 'nft', token: NFT, spender: TREASURY, id: 7n }], policyWith((p) => { p.assets.push({ id: 'nft', chain: C, address: NFT, perTx: '0' }) }), {
      verdict: 'deny',
      findings: ['over-per-tx (deny): Simulated approval of 1 nft is over the per-transaction limit of 0 nft'],
    }],
  ])('checks an approval %s as if the calldata gave it', async (_what, approvals, policy, expected) => {
    expect(await check(approvals, policy)).toEqual(expected)
  })

  it('does not check an approval twice when the calldata gives it', async () => {
    const request = tx({ to: USDC, data: encodeFunctionData({ abi: erc20, functionName: 'approve', args: [TREASURY, 200_000_000n] }) })
    expect(await check([allowance(TREASURY, 200_000_000n)], basePolicy(), request)).toEqual({
      verdict: 'ask',
      findings: ['above-ask-threshold (ask): Approval (approve) of 200000000 usdc is above the approval threshold of 100000000 usdc'],
    })
  })

  it('checks the allowance that increaseAllowance leaves, which can be more than it adds', async () => {
    const increase = (amount: bigint) => tx({ to: USDC, data: encodeFunctionData({ abi: erc20, functionName: 'increaseAllowance', args: [TREASURY, amount] }) })
    expect(await check([allowance(TREASURY, 550_000_000n)], basePolicy(), increase(100_000_000n))).toEqual({
      verdict: 'deny',
      findings: ['over-per-tx (deny): Simulated approval of 550000000 usdc is over the per-transaction limit of 500000000 usdc'],
    })
    // From nothing, it leaves what it adds, which the calldata is checked for.
    expect(await check([allowance(TREASURY, 200_000_000n)], basePolicy(), increase(200_000_000n))).toEqual({
      verdict: 'ask',
      findings: ['above-ask-threshold (ask): Approval (increaseAllowance) of 200000000 usdc is above the approval threshold of 100000000 usdc'],
    })
  })

  it('does not check again an allowance that a token keeps below what approve gives', async () => {
    // Tokens with 96-bit balances, such as UNI and COMP, keep approve(x, max) as 2^96 - 1.
    const request = tx({ to: USDC, data: encodeFunctionData({ abi: erc20, functionName: 'approve', args: [TREASURY, maxUint256] }) })
    const unlimited = policyWith((p) => { p.approvals = { allowUnlimited: true } })
    expect(await check([allowance(TREASURY, 2n ** 96n - 1n)], unlimited, request)).toEqual({ verdict: 'allow', findings: [] })
  })

  it('sees when approve(x, 0) on an NFT contract gives NFT 0 to x', async () => {
    const policy = policyWith((p) => { p.assets.push({ id: 'nft', chain: C, address: NFT }) })
    const request = tx({ to: NFT, data: encodeFunctionData({ abi: erc20, functionName: 'approve', args: [ATTACKER, 0n] }) })
    expect(await check(undefined, policy, request)).toEqual({ verdict: 'allow', findings: [] }) // the calldata alone could be a revoke
    expect(await check([{ kind: 'nft', token: NFT, spender: ATTACKER, id: 0n }], policy, request)).toEqual({
      verdict: 'deny',
      findings: [`unknown-spender (deny): simulation shows that ${ATTACKER} may take NFT 0 of ${NFT}, but spender ${ATTACKER} is not in the policy`],
    })
  })

  it('leaves approvals unchecked, as before, if the simulator does not report them', async () => {
    expect(await check(undefined)).toEqual({ verdict: 'allow', findings: [] })
  })

  it('adds up the NFTs of a collection that leave, and one that comes in does not make up for them', async () => {
    const changes = [{ token: NFT, id: 7n, diff: -1n }, { token: NFT, id: 8n, diff: 1n }, { token: NFT, id: 9n, diff: -1n }]
    const listed = await setup({ simulator: giving([], changes) }, policyWith((p) => { p.assets.push({ id: 'nft', chain: C, address: NFT, perTx: '1' }) })).fence.check(swap())
    expect(listed.findings.map((f) => `${f.code}: ${f.message}`)).toEqual(['over-per-tx: Simulated outflow of 2 nft is over the per-transaction limit of 1 nft'])
    expect(listed.spends).toContainEqual({ asset: 'nft', amount: 2n })
    const unlisted = await setup({ simulator: giving([], changes) }).fence.check(swap())
    expect(unlisted.findings.map((f) => `${f.code}: ${f.message}`)).toEqual([`simulated-unknown-outflow: simulation shows 2 of ${NFT} (id 7, 9) leaving the account, which is not an allowed asset`])
  })

  /** Tokens that nobody knows. A contract can log as many as it has gas for, for example to hide the one line that matters. */
  const others = Array.from({ length: 30 }, (_, i) => toHex(i + 1, { size: 20 }) as Address)

  it('gives a person, the agent and the audit log the first entries of a long list, what matters most before the rest', async () => {
    const policy = policyWith((p) => {
      p.onViolation = { unknownAsset: 'ask', unknownContract: 'ask' }
      p.simulation = { onUnavailable: 'ask' }
    })
    const NATIVE = '0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee' as Address
    const seen = {
      reverted: false,
      changes: [...others.map((token) => ({ token, diff: 7n })), { token: USDC, diff: 7n }, ...others.map((token) => ({ token, diff: -7n })), { token: ROUTER, diff: -7n }, { token: USDC, diff: -7n }, { token: NATIVE, diff: -7n }],
      approvals: [...others.map((token) => allowance(ATTACKER, 7n, token)), allowance(ATTACKER, 7n, ROUTER), allowance(ATTACKER, 7n)],
      unreadable: [...others, ROUTER, USDC],
    }
    const asked: any[] = []
    const { fence, audit } = setup({ simulator: { simulate: async () => seen }, approver: async (request) => { asked.push(request); return { approved: true } } }, policy)
    await fence.account.signTransaction(swap())

    // The approver of a library gets the whole lists.
    const { simulation, findings } = asked[0]
    const first = [USDC, ROUTER, ...others]
    expect(simulation.changes.map((c: any) => [c.token, c.diff])).toEqual([[NATIVE, -7n], ...first.map((token) => [token, -7n]), [USDC, 7n], ...others.map((token) => [token, 7n])])
    expect(simulation.approvals.map((a: any) => a.token)).toEqual(first)
    expect(simulation.unreadable).toEqual(first)
    // Of each kind of finding there are 20, and one that says how many more there are.
    const kinds = [...new Set(findings.map((f: any) => f.code))]
    expect(kinds.sort()).toEqual(['simulated-unknown-outflow', 'simulation-unreadable', 'unknown-asset', 'unknown-spender'])
    const of = (code: string) => findings.filter((f: any) => f.code === code).map((f: any) => f.message)
    for (const [code, token, rest] of [['simulated-unknown-outflow', ROUTER, 11], ['simulation-unreadable', USDC, 12], ['unknown-asset', ROUTER, 11], ['unknown-spender', USDC, 12]] as const) {
      expect(of(code), code).toHaveLength(21)
      expect(of(code)[0], code).toContain(token)
      expect(of(code)[20], code).toBe(`and ${rest} more like this (${code})`)
    }
    expect(audit.entries[0].findings).toEqual(findings)
    expect(audit.entries[0].simulation).toEqual({
      ran: true,
      reverted: false,
      changes: simulation.changes.slice(0, 20),
      approvals: simulation.approvals.slice(0, 20),
      unreadable: simulation.unreadable.slice(0, 20),
      omitted: { changes: 44, approvals: 12, unreadable: 12 },
    })
  })

  it('does not let a contract hide an approval behind others that it only claims to be for the same token', async () => {
    // Any contract can log an allowance like Permit2 does, for any token. Only one at Permit2 itself takes the place of its token.
    const claimedBy = (permit2: Address): SimulatedApproval => ({ ...unlimitedPermit2, permit2 })
    const given = [...others.map(claimedBy), claimedBy(ROUTER), allowance(ATTACKER, 7n), claimedBy(getAddress(PERMIT2))]
    const { simulation, findings } = await setup({ simulator: giving(given) }).fence.check(swap())
    expect(simulation!.approvals).toEqual([allowance(ATTACKER, 7n), claimedBy(getAddress(PERMIT2)), claimedBy(ROUTER), ...others.map(claimedBy)])
    expect(findings.filter((f) => f.code === 'unknown-spender')[0].message).toContain('may spend up to 7 usdc')
  })

  it('does not let many NFTs of one collection hide another token of the policy', async () => {
    const policy = policyWith((p) => { p.assets.push({ id: 'apes', chain: C, address: APES }) })
    // Also if its address comes in two spellings.
    const nfts = others.map((_, i) => ({ token: i % 2 ? getAddress(APES) : APES, id: BigInt(i), diff: -1n }))
    const spent = { token: USDC, diff: -7n }
    const taken = others.map((_, i): SimulatedApproval => ({ kind: 'nft', token: APES, spender: ATTACKER, id: BigInt(i) }))
    const { simulation, findings } = await setup({ simulator: giving([...taken, allowance(ATTACKER, 7n)], [...nfts, spent]) }, policy).fence.check(swap())
    expect(simulation!.changes).toEqual([nfts[0], spent, ...nfts.slice(1)])
    expect(simulation!.approvals).toEqual([taken[0], allowance(ATTACKER, 7n), ...taken.slice(1)])
    expect(findings[1].message).toContain('may spend up to 7 usdc')
  })

  it('does not let NFTs that come in push those of the same collection that leave behind others', async () => {
    const policy = policyWith((p) => { p.assets.push({ id: 'nft', chain: C, address: NFT }, { id: 'apes', chain: C, address: APES }) })
    const [comes, leaves, ape, ape2] = [{ token: NFT, id: 1n, diff: 1n }, { token: NFT, id: 2n, diff: -1n }, { token: APES, id: 3n, diff: -1n }, { token: APES, id: 4n, diff: -1n }]
    const { simulation } = await setup({ simulator: giving([], [comes, leaves, ape, ape2]) }, policy).fence.check(swap())
    expect(simulation!.changes).toEqual([leaves, ape, ape2, comes])
  })

  it('checks all entries of a long list', async () => {
    const listed = policyWith((p) => { p.assets.push({ id: 'nft', chain: C, address: NFT, perTx: '29' }) })
    const spenders = others.map((spender) => ({ address: spender }))
    const known = policyWith((p) => { p.recipients.push(...spenders) })
    // The last approval is over the limit, and only together the NFTs are.
    expect(await check([...others.map((spender) => allowance(spender, 7n)), allowance(TREASURY, 600_000_000n)], known)).toEqual({
      verdict: 'deny',
      findings: ['over-per-tx (deny): Simulated approval of 600000000 usdc is over the per-transaction limit of 500000000 usdc'],
    })
    const nfts = others.map((_, i) => ({ token: NFT, id: BigInt(i), diff: -1n }))
    expect((await setup({ simulator: giving([], nfts) }, listed).fence.check(swap())).findings.map((f) => f.message)).toEqual(['Simulated outflow of 30 nft is over the per-transaction limit of 29 nft'])
    // One finding refuses it, after many that only ask.
    const asks = policyWith((p) => { p.onViolation = { unknownAsset: 'ask' } })
    const junk = others.map((token) => ({ token, diff: -7n }))
    expect(await setup({ simulator: giving([allowance(TREASURY, 7n)], junk) }, asks).fence.check(swap())).toMatchObject({ verdict: 'ask', findings: { length: 21, 20: { verdict: 'ask' } } })
    expect(await setup({ simulator: giving([allowance(TREASURY, MAX_UINT256)], junk) }, asks).fence.check(swap())).toMatchObject({ verdict: 'deny', findings: { length: 22 } })
    // The line about those that are not shown is as strict as they are.
    expect((await setup({ simulator: giving([], junk) }).fence.check(swap())).findings[20]).toEqual({ code: 'simulated-unknown-outflow', verdict: 'deny', message: 'and 10 more like this (simulated-unknown-outflow)' })
    // Without a limit for them, the first ids are named.
    const named = (await setup({ simulator: giving([], nfts) }).fence.check(swap())).findings.map((f) => f.message)
    expect(named).toEqual([`simulation shows 30 of ${NFT} (id ${Array.from({ length: 20 }, (_, i) => i).join(', ')} and 10 more) leaving the account, which is not an allowed asset`])
  })

  it('does not cut a list of 20', async () => {
    const some = others.slice(0, 20)
    const seen = { reverted: false, changes: some.map((token) => ({ token, diff: 7n })), approvals: some.map((spender) => allowance(spender, 7n)), unreadable: some }
    const policy = policyWith((p) => { p.simulation = { onUnavailable: 'ask' } })
    const { fence, audit } = setup({ simulator: { simulate: async () => seen } }, policy)
    const { findings } = await fence.check(swap())
    expect(findings.map((f) => f.code)).toEqual([...Array(20).fill('simulation-unreadable'), ...Array(20).fill('unknown-spender')])
    await denied(fence.account.signTransaction(swap()))
    expect(audit.entries[0].simulation).toEqual({ ran: true, ...seen })
  })

  it('does not fail at lists that are longer than the arguments that a function can take', async () => {
    const policy = policyWith((p) => {
      p.onViolation = { unknownAsset: 'ask' }
      p.simulation = { onUnavailable: 'allow' }
    })
    const many = Array.from({ length: 150_000 }, (_, i) => toHex(i + 1, { size: 20 }))
    const { verdict, findings } = await check([...many.map((token) => allowance(TREASURY, 7n, token)), allowance(TREASURY, MAX_UINT256)], policy)
    expect([verdict, findings.length]).toEqual(['deny', 22])
    const out = [...many.map((token) => ({ token, diff: -7n })), { token: USDC, diff: -600_000_000n }]
    expect(await setup({ simulator: giving([], out) }, policy).fence.check(swap())).toMatchObject({ verdict: 'deny', findings: { length: 22 } })
  })

  it('writes the ids, the approvals and what the simulation cannot tell into the audit log', async () => {
    const policy = policyWith((p) => {
      p.assets.push({ id: 'nft', chain: C, address: NFT })
      p.simulation = { onUnavailable: 'allow' }
    })
    const cannotTell = { unreadable: [OTHER_TOKEN], nativeUnverified: 'node did not trace native transfers' }
    const seen = await giving([allowance(TREASURY, 5n)], [{ token: NFT, id: 7n, diff: -1n }]).simulate({} as any)
    const { fence, audit } = setup({ simulator: { simulate: async () => ({ ...seen, ...cannotTell }) } }, policy)
    await fence.account.signTransaction(swap())
    expect(audit.entries[0].simulation).toEqual({
      ran: true,
      reverted: false,
      changes: [{ token: NFT, id: 7n, diff: -1n }],
      approvals: [{ kind: 'allowance', token: USDC, spender: TREASURY, amount: 5n }],
      ...cannotTell,
    })
  })
})
