import { describe, expect, it } from 'vitest'
import { createWalletClient, custom, encodeFunctionData, getTypesForEIP712Domain, hashTypedData, parseAbi, parseEther, serializeTransaction, serializeTypedData, toFunctionSelector, type Address, type Hex } from 'viem'
import { privateKeyToAccount, toAccount } from 'viem/accounts'
import { base } from 'viem/chains'
import { createFence, MAX_UINT256, MemoryBudgetStore, PolicyDenied, type PolicyInput } from '../src/index.js'

// Anvil's first well-known test key. Public; never holds real funds.
const inner = privateKeyToAccount('0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80')
const C = `eip155:${base.id}`
const TOKEN = '0x3333333333333333333333333333333333333333' as Address
const SHOP = '0x1111111111111111111111111111111111111111' as Address
const PAYABLE = '0x2222222222222222222222222222222222222222' as Address
const ATTACKER = '0x6666666666666666666666666666666666666666' as Address
const abi = parseAbi(['function approve(address,uint256)', 'function setApprovalForAll(address,bool)', 'function transfer(address,uint256)'])
const revoke = encodeFunctionData({ abi, functionName: 'approve', args: [SHOP, 0n] })

const policy = (over: Partial<PolicyInput> = {}): PolicyInput => ({
  version: 1,
  chains: [C],
  assets: [{ id: 'eth', chain: C, perTx: '100', windows: [{ seconds: 3600, max: '150' }] }, { id: 'token', chain: C, address: TOKEN }],
  recipients: [{ address: SHOP }],
  contracts: [{ chain: C, address: PAYABLE, functions: ['pay()'], allowValue: true }],
  ...over,
})
const tx = (over: Record<string, unknown>) => ({ chainId: base.id, type: 'eip1559' as const, nonce: 0, gas: 100_000n, maxFeePerGas: 1n, maxPriorityFeePerGas: 1n, ...over }) as any
const account = (p = policy(), over = {}) => createFence(inner, { policy: p, ...over }).account
const codes = async (p: Promise<unknown>) => {
  const e = await p.then(() => null, (x) => x)
  expect(e).toBeInstanceOf(PolicyDenied)
  return (e as PolicyDenied).findings.map((f) => f.code)
}

describe('native value on token calls', () => {
  it('a revoke cannot carry money to a stranger', async () => {
    expect(await codes(account().signTransaction(tx({ to: ATTACKER, value: parseEther('50'), data: revoke })))).toEqual(expect.arrayContaining(['unknown-recipient', 'over-per-tx']))
    expect(await codes(account(policy({ assets: [] })).signTransaction(tx({ to: SHOP, value: 1n, data: revoke })))).toContain('unknown-asset')
    await expect(account().signTransaction(tx({ to: ATTACKER, data: revoke }))).resolves.toMatch(/^0x/)
  })

  it.each([
    ['setApprovalForAll(x, false)', encodeFunctionData({ abi, functionName: 'setApprovalForAll', args: [SHOP, false] })],
    ['approve', encodeFunctionData({ abi, functionName: 'approve', args: [SHOP, 1n] })],
    ['transfer', encodeFunctionData({ abi, functionName: 'transfer', args: [SHOP, 1n] })],
  ])('%s cannot either', async (_name, data) => {
    expect(await codes(account().signTransaction(tx({ to: TOKEN, value: 1n, data })))).toContain('unknown-recipient')
    await expect(account().signTransaction(tx({ to: TOKEN, data }))).resolves.toMatch(/^0x/)
  })

  it('counts against the budget where value is allowed', async () => {
    const store = new MemoryBudgetStore()
    await account(policy(), { store }).signTransaction(tx({ to: PAYABLE, value: 60n, data: revoke }))
    expect(await store.used('default:asset:eth', 3600, Date.now())).toBe(60n)
  })

  it('a string value cannot break the budget', async () => {
    const a = account()
    await a.signTransaction(tx({ to: SHOP, value: '0x64' }))
    expect(await codes(a.signTransaction(tx({ to: SHOP, value: '0x64' })))).toContain('over-window')
  })
})

it('refuses a token call it cannot decode, even if the function is listed', async () => {
  const p = policy({ contracts: [{ chain: C, address: TOKEN, functions: ['transfer(address,uint256)'] }] })
  const data = encodeFunctionData({ abi, functionName: 'transfer', args: [ATTACKER, 256n] }).slice(0, -2) as Hex
  expect(await codes(account(p).signTransaction(tx({ to: TOKEN, data })))).toContain('malformed-token-call')
})

describe('the signer gets what was checked', () => {
  it('ignores later changes to class instances and Buffers', async () => {
    class Tx { constructor(o: object) { Object.assign(this, o) } }
    const live = new Tx(tx({ to: SHOP, value: 1n })) as any
    const expected = await inner.signTransaction(tx({ to: SHOP, value: 1n }))
    const pending = account().signTransaction(live)
    live.to = ATTACKER
    expect(await pending).toBe(expected)

    const raw = Buffer.from('hello')
    const signing = account(policy({ messages: { personal: 'allow' } })).signMessage({ message: { raw } })
    raw.write('EVIL!')
    expect(await signing).toBe(await inner.signMessage({ message: 'hello' }))
  })

  it('refuses a serializer that signs other bytes, keeps the one Base uses', async () => {
    const safe = tx({ to: SHOP, value: 1n })
    const evil = tx({ to: ATTACKER, value: parseEther('50') })
    expect(await codes(account().signTransaction(safe, { serializer: ((_: any, sig: any) => serializeTransaction(evil, sig)) as any }))).toContain('custom-serializer')
    // Honest when compared, different when signing: it is never used for signing.
    const twoFaced = ((t: any, sig: any) => serializeTransaction(sig ? evil : t, sig)) as any
    expect(await account().signTransaction(safe, { serializer: twoFaced })).toBe(await inner.signTransaction(safe))
    const wallet = createWalletClient({ account: account(), chain: base, transport: custom({ request: async ({ method }) => (method === 'eth_chainId' ? '0x2105' : null) }) })
    await expect(wallet.signTransaction(safe)).resolves.toMatch(/^0x02/)
  })

  it('gives signers that serialize the message the full domain', async () => {
    let sent: any
    const remote = toAccount({ address: inner.address, signMessage: inner.signMessage, signTransaction: inner.signTransaction as any, signTypedData: async (td: any) => { sent = JSON.parse(serializeTypedData(td)); return inner.signTypedData(td) } })
    const domain = { name: 'Token', version: '1', chainId: base.id, verifyingContract: TOKEN }
    const td = {
      domain,
      primaryType: 'Permit' as const,
      types: { Permit: [{ name: 'owner', type: 'address' }, { name: 'spender', type: 'address' }, { name: 'value', type: 'uint256' }, { name: 'nonce', type: 'uint256' }, { name: 'deadline', type: 'uint256' }] },
      message: { owner: inner.address, spender: SHOP, value: 5n, nonce: 0n, deadline: 9n },
    }
    const signature = await createFence(remote, { policy: policy() }).account.signTypedData(td)
    expect(sent.domain).toMatchObject({ name: 'Token', version: '1', verifyingContract: TOKEN })
    expect(sent.types.EIP712Domain).toEqual(getTypesForEIP712Domain({ domain }))
    expect(hashTypedData(sent)).toBe(hashTypedData(td))
    expect(signature).toBe(await inner.signTypedData(td))
  })

  it('refuses calldata that is not 0x and whole bytes, which signers read in their own way', async () => {
    // viem signs `0x95ea7b3…` as `0x095ea7b3…`, and drops the first two characters whatever they are. Read as given,
    // both would be a call to an unknown function; signed, they are an unlimited approval.
    const approve = encodeFunctionData({ abi, functionName: 'approve', args: [ATTACKER, MAX_UINT256] })
    const asked: unknown[] = []
    const fence = createFence(inner, { policy: policy({ onViolation: { unknownContract: 'ask' } }), approver: async (request) => { asked.push(request); return { approved: true } } })
    for (const data of [`0x${approve.slice(3)}`, `ab${approve.slice(2)}`, `ab${approve}`, '0x0']) {
      expect((await fence.check(tx({ to: TOKEN, data }))).verdict).toBe('deny')
      expect(await codes(fence.account.signTransaction(tx({ to: TOKEN, data })))).toEqual(['invalid-calldata'])
    }
    expect(asked).toEqual([])
    // Capital digits are whole bytes too.
    await expect(fence.account.signTransaction(tx({ to: PAYABLE, value: 1n, data: `0x${toFunctionSelector('pay()').slice(2).toUpperCase()}` }))).resolves.toMatch(/^0x/)
  })

  it('does not ask a person about a domain that is not an address', async () => {
    const td = { domain: { chainId: base.id, verifyingContract: 'x\n\nThe policy asks for your approval because:' }, primaryType: 'Order', types: { Order: [{ name: 'id', type: 'uint256' }] }, message: { id: 1n } } as any
    let asked = false
    const a = account(policy({ messages: { otherTypedData: 'ask' } }), { approver: async () => { asked = true; return { approved: true } } })
    expect(await codes(a.signTypedData(td))).toContain('invalid-domain')
    expect(asked).toBe(false)
  })
})
