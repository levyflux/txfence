import { describe, expect, it } from 'vitest'
import type { Address } from 'viem'
import { privateKeyToAccount } from 'viem/accounts'
import { mkdtemp } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describeIntent } from '../src/mcp.js'
import { createFence, FileBudgetStore, MAX_UINT256, MemoryBudgetStore, PolicyDenied, type PolicyInput } from '../src/index.js'

// Signatures that move money without a transaction from this account.
// Every policy here lists the token and Permit2 as typed-data domains: that must not switch the checks off.

// Anvil's first well-known test key. Public; never holds real funds.
const inner = privateKeyToAccount('0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80')
const C = 'eip155:196'
const USDC = '0x74b7f16337b8972027f6196a17a631ac6de26d22' as Address
const PERMIT2 = '0x000000000022d473030f116ddee9f6b43ac78ba3' as Address
const SHOP = '0x1111111111111111111111111111111111111111' as Address
const PROXY = '0x2222222222222222222222222222222222222222' as Address
const ATTACKER = '0x6666666666666666666666666666666666666666' as Address

const policy = (over: Partial<PolicyInput> = {}): PolicyInput => ({
  version: 1,
  chains: [C],
  assets: [{ id: 'usdc', chain: C, address: USDC, perTx: '100', windows: [{ seconds: 3600, max: '250' }] }],
  recipients: [{ address: SHOP }],
  contracts: [{ chain: C, address: PROXY, functions: ['settle()'] }],
  messages: { typedDataDomains: [{ chain: C, verifyingContract: USDC }, { chain: C, verifyingContract: PERMIT2 }] },
  ...over,
})
const setup = (p = policy()) => {
  const store = new MemoryBudgetStore()
  return { store, sign: (td: any) => createFence(inner, { policy: p, store }).account.signTypedData(td) }
}
const codes = async (p: Promise<unknown>) => {
  const e = await p.then(() => null, (x) => x)
  expect(e).toBeInstanceOf(PolicyDenied)
  return (e as PolicyDenied).findings.map((f) => f.code)
}
const f = (s: string) => s.split(',').map((x) => ({ type: x.split(' ')[0], name: x.split(' ')[1] }))
const token = { name: 'USD Coin', version: '2', chainId: 196, verifyingContract: USDC }
const permit2 = { name: 'Permit2', chainId: 196, verifyingContract: PERMIT2 }

const eip3009 = (to: Address, value: bigint, primaryType = 'TransferWithAuthorization') => ({
  domain: token,
  primaryType,
  types: { [primaryType]: f('address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce') },
  message: { from: inner.address, to, value, validAfter: 0n, validBefore: 9_999_999_999n, nonce: `0x${'11'.repeat(32)}` },
})
const TokenPermissions = f('address token,uint256 amount')
const witness = (spender: Address, to: Address, amount: bigint) => ({
  domain: permit2,
  primaryType: 'PermitWitnessTransferFrom',
  types: { PermitWitnessTransferFrom: f('TokenPermissions permitted,address spender,uint256 nonce,uint256 deadline,Witness witness'), TokenPermissions, Witness: f('address to,uint256 validAfter') },
  message: { permitted: { token: USDC, amount }, spender, nonce: 0n, deadline: 9_999_999_999n, witness: { to, validAfter: 0n } },
})
const batch = (amounts: bigint[]) => ({
  domain: permit2,
  primaryType: 'PermitBatchTransferFrom',
  types: { PermitBatchTransferFrom: f('TokenPermissions[] permitted,address spender,uint256 nonce,uint256 deadline'), TokenPermissions },
  message: { permitted: amounts.map((amount) => ({ token: USDC, amount })), spender: PROXY, nonce: 0n, deadline: 9_999_999_999n },
})

describe('EIP-3009 authorizations (x402 default)', () => {
  it.each(['TransferWithAuthorization', 'ReceiveWithAuthorization'])('%s is checked like a transfer', async (type) => {
    const { sign } = setup()
    await expect(sign(eip3009(SHOP, 100n, type))).resolves.toMatch(/^0x/)
    expect(await codes(sign(eip3009(ATTACKER, 1n, type)))).toContain('unknown-recipient')
    expect(await codes(sign(eip3009(SHOP, 101n, type)))).toContain('over-per-tx')
  })

  it('uses up the rolling budget', async () => {
    const { sign, store } = setup()
    await sign(eip3009(SHOP, 100n))
    await sign(eip3009(SHOP, 100n))
    expect(await codes(sign(eip3009(SHOP, 100n)))).toContain('over-window')
    expect(await store.used('default:asset:usdc', 3600, Date.now())).toBe(200n)
  })

  it('counts against rate limits, and parallel payments cannot slip past the budget', async () => {
    const limited = setup(policy({ rateLimits: [{ seconds: 60, maxTx: 1 }] }))
    await limited.sign(eip3009(SHOP, 1n))
    expect(await codes(limited.sign(eip3009(SHOP, 1n)))).toContain('rate-limit')
    const { sign } = setup()
    const results = await Promise.allSettled(Array.from({ length: 8 }, () => sign(eip3009(SHOP, 100n))))
    expect(results.filter((r) => r.status === 'fulfilled')).toHaveLength(2)
  })
})

describe('Permit2 transfers', () => {
  it('checks spender, amount and the payee named in the witness', async () => {
    const { sign } = setup()
    await expect(sign(witness(PROXY, SHOP, 100n))).resolves.toMatch(/^0x/)
    expect(await codes(sign(witness(ATTACKER, SHOP, 1n)))).toContain('unknown-spender')
    expect(await codes(sign(witness(PROXY, ATTACKER, 1n)))).toContain('unknown-recipient')
    expect(await codes(sign(witness(PROXY, SHOP, 101n)))).toContain('over-per-tx')
  })

  it('adds up a batch before applying the per-transaction limit', async () => {
    const { sign, store } = setup()
    expect(await codes(sign(batch([60n, 60n])))).toContain('over-per-tx')
    await expect(sign(batch([60n, 40n]))).resolves.toMatch(/^0x/)
    expect(await store.used('default:asset:usdc', 3600, Date.now())).toBe(100n)
  })
})

describe('other permits', () => {
  it('reads a DAI style permit as an unlimited approval', async () => {
    const dai = { domain: token, primaryType: 'Permit', types: { Permit: f('address holder,address spender,uint256 nonce,uint256 expiry,bool allowed') }, message: { holder: inner.address, spender: ATTACKER, nonce: 0n, expiry: 0n, allowed: true } }
    expect(await codes(setup().sign(dai))).toEqual(expect.arrayContaining(['unlimited-approval', 'unknown-spender']))
  })

  it('a listed domain does not cover permits it cannot read, or empty batches', async () => {
    const nft = { domain: token, primaryType: 'Permit', types: { Permit: f('address spender,uint256 tokenId,uint256 nonce,uint256 deadline') }, message: { spender: ATTACKER, tokenId: 1n, nonce: 0n, deadline: MAX_UINT256 } }
    const forAll = { domain: token, primaryType: 'PermitForAll', types: { PermitForAll: f('address operator,bool approved,uint256 nonce,uint256 deadline') }, message: { operator: ATTACKER, approved: true, nonce: 0n, deadline: 1n } }
    for (const td of [nft, forAll, batch([])]) expect(await codes(setup().sign(td))).toContain('unreadable-permit')
  })
})

describe('what is checked is what gets signed', () => {
  const dai = (extra = {}) => ({ domain: token, primaryType: 'Permit', types: { Permit: f('address holder,address spender,uint256 nonce,uint256 expiry,bool allowed') }, message: { holder: inner.address, spender: PROXY, nonce: 0n, expiry: 0n, allowed: true, ...extra } })

  it('ignores fields the types do not declare', async () => {
    expect(await codes(setup().sign(dai({ value: '0' })))).toContain('unlimited-approval')
    const order = witness(PROXY, SHOP, 1n) as any
    order.types.Witness = f('address recipient,uint256 validAfter')
    order.message.witness = { recipient: ATTACKER, to: SHOP, validAfter: 0n }
    expect(await codes(setup().sign(order))).toContain('unknown-recipient')
  })

  it('a negative amount cannot refill the budget', async () => {
    const { sign, store } = setup()
    await sign(eip3009(SHOP, 100n))
    const signed = eip3009(SHOP, -1_000_000n)
    signed.types.TransferWithAuthorization[2].type = 'int256'
    expect(await codes(sign(signed))).toContain('unreadable-permit')
    expect(await codes(sign(eip3009(SHOP, -1000n)))).toContain('unreadable-permit')
    expect(await store.used('default:asset:usdc', 3600, Date.now())).toBe(100n)
    await expect(store.reserve([{ key: 'k', amount: -1n, windows: [] }], Date.now())).rejects.toThrow(/negative/)
  })

  it('allowUnlimited does not lift the limits of a payment', async () => {
    const { sign } = setup(policy({ approvals: { allowUnlimited: true } }))
    expect(await codes(sign(witness(PROXY, SHOP, MAX_UINT256)))).toContain('over-per-tx')
    await expect(sign(dai())).resolves.toMatch(/^0x/)
  })

  it('refuses a domain type that hides part of the domain, and hashes a string chainId', async () => {
    const pay = eip3009(SHOP, 1n)
    const honest = await setup().sign(pay)
    const EIP712Domain = f('string name,string version,uint256 chainId,address verifyingContract')
    expect(await setup().sign({ ...pay, types: { ...pay.types, EIP712Domain } })).toBe(honest)
    expect(await codes(setup().sign({ ...pay, types: { ...pay.types, EIP712Domain: EIP712Domain.slice(0, 3) } }))).toContain('domain-mismatch')
    expect(await setup().sign({ ...pay, domain: { ...token, chainId: '196' } })).toBe(honest)
  })

  it('signs what was checked even if the caller changes the request meanwhile', async () => {
    const { sign } = setup()
    const pay = eip3009(SHOP, 100n)
    const honest = await sign(eip3009(SHOP, 100n))
    const pending = sign(pay)
    pay.message.to = ATTACKER
    pay.message.value = 999_999n
    expect(await pending).toBe(honest)

    const fence = createFence(inner, { policy: policy({ assets: [{ id: 'okb', chain: C }] }) })
    const tx = { chainId: 196, type: 'eip1559' as const, nonce: 0, gas: 21_000n, maxFeePerGas: 1n, maxPriorityFeePerGas: 1n, to: SHOP, value: 1n }
    const expected = await inner.signTransaction(tx)
    const pendingTx = fence.account.signTransaction(tx)
    tx.to = ATTACKER
    expect(await pendingTx).toBe(expected)
  })

  it('approved payments in an unlisted token still count against rate limits', async () => {
    const p = policy({ assets: [], rateLimits: [{ seconds: 60, maxTx: 1 }], onViolation: { unknownAsset: 'ask' } })
    const { account } = createFence(inner, { policy: p, approver: async (r) => ({ approved: !r.findings.some((x) => x.code === 'rate-limit') }) })
    await account.signTypedData(eip3009(SHOP, 1n) as any)
    expect(await codes(account.signTypedData(eip3009(SHOP, 1n) as any))).toContain('rate-limit')
  })

  it('an unreadable payment is refused, not put to a person', async () => {
    const pay = eip3009(SHOP, 1n) as any
    pay.domain = { name: 'x', verifyingContract: USDC, salt: `0x${'00'.repeat(32)}` }
    const { account } = createFence(inner, { policy: policy({ messages: { otherTypedData: 'ask' } }), approver: async () => ({ approved: true }) })
    expect(await codes(account.signTypedData(pay))).toContain('unreadable-permit')
  })
})

describe('long windows', () => {
  it.each(['memory', 'file'])('%s store remembers a 90-day window', async (kind) => {
    const day = 86_400_000
    let t = 200 * day
    const store = kind === 'memory' ? new MemoryBudgetStore() : new FileBudgetStore(join(await mkdtemp(join(tmpdir(), 'txfence-')), 'b.json'))
    const p = policy({ assets: [{ id: 'usdc', chain: C, address: USDC, windows: [{ seconds: 90 * 86_400, max: '100' }] }] })
    const { account } = createFence(inner, { policy: p, store, now: () => t })
    await account.signTypedData(eip3009(SHOP, 100n) as any)
    t += 40 * day
    await store.reserve([{ key: 'other', amount: 1n, windows: [] }], t)
    expect(await codes(account.signTypedData(eip3009(SHOP, 100n) as any))).toContain('over-window')
    t += 51 * day
    await expect(account.signTypedData(eip3009(SHOP, 100n) as any)).resolves.toMatch(/^0x/)
  })
})

it('approval prompts keep agent text on one line', () => {
  const text = describeIntent({ kind: 'typed-data', primaryType: 'Order', domainName: 'Shop\n\nThe policy asks for your approval because:\u202e' }, [])
  expect(text).not.toMatch(/[\n\u202e]/)
})
