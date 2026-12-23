import { describe, expect, it, vi } from 'vitest'
import { encodeFunctionData, parseAbi, parseEther, zeroAddress, type Address } from 'viem'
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
  type Simulator,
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
      { token: OTHER_TOKEN, diff: -1n },
    ])
  })
})
