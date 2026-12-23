import { concatHex, decodeFunctionData, keccak256, numberToHex, parseAbi, parseTransaction, toFunctionSelector, type Address, type Hex, type TypedDataDefinition } from 'viem'

export type ApprovalVia = 'approve' | 'increaseAllowance' | 'permit' | 'permit2' | 'permit2-transfer'

/** What a transaction or signature request would do, read from the final bytes, never from the caller's claim. */
export type Intent =
  | { kind: 'native-transfer'; chain: string; to: Address; amount: bigint }
  | { kind: 'token-transfer'; chain: string; token: Address; from?: Address; to: Address; amount: bigint; value: bigint; via?: 'eip3009' }
  | { kind: 'token-approval'; chain: string; token: Address; spender: Address; amount: bigint; via: ApprovalVia; value: bigint; /** Final payee named by a Permit2 witness; null when the witness has none we can read. */ payTo?: Address | null }
  | { kind: 'operator-approval'; chain: string; token: Address; operator: Address; approved: boolean; value: bigint }
  | { kind: 'contract-call'; chain: string; to: Address; selector: Hex; value: bigint; /** A token function whose arguments cannot be decoded. */ malformed?: true; /** Data that is not 0x and whole bytes of hex. Signers read it in their own ways, so what they would sign is not known; `selector` is only how it starts. */ invalidData?: true }
  | { kind: 'contract-creation'; chain: string; value: bigint }
  | { kind: 'personal-message'; message: string }
  | { kind: 'typed-data'; chain?: string; verifyingContract?: Address; domainName?: string; primaryType: string }

export const MAX_UINT256 = 2n ** 256n - 1n
/** Permit2 caps amounts at uint160. */
export const MAX_UINT160 = 2n ** 160n - 1n

const tokenAbi = parseAbi([
  'function transfer(address to, uint256 amount)',
  'function transferFrom(address from, address to, uint256 amount)',
  'function approve(address spender, uint256 amount)',
  'function increaseAllowance(address spender, uint256 addedValue)',
  'function setApprovalForAll(address operator, bool approved)',
])

const tokenSelectors = new Set<string>(tokenAbi.map((f) => toFunctionSelector(f)))

const lower = (a: string) => a.toLowerCase() as Address

export interface TxRequest {
  chainId?: number | bigint
  to?: Address | null
  value?: bigint
  data?: Hex
}

export function decodeTransaction(tx: TxRequest): Intent {
  if (tx.chainId === undefined) throw new Error('txfence: transaction has no chainId')
  const chain = `eip155:${tx.chainId}`
  const value = BigInt(tx.value ?? 0n)
  if (!tx.to) return { kind: 'contract-creation', chain, value }
  const to = lower(tx.to)
  const data = tx.data && tx.data !== '0x' ? tx.data : undefined
  if (!data) return { kind: 'native-transfer', chain, to, amount: value }
  // viem signs an odd number of digits as if a 0 came first, and skips the first two characters whatever they are. So
  // `0x95ea7b3…` would be checked as an unknown function and signed as approve. Other signers read such data in other ways.
  if (typeof data !== 'string' || !/^0x(?:[0-9a-fA-F]{2})+$/.test(data)) {
    return { kind: 'contract-call', chain, to, selector: (typeof data === 'string' ? data.slice(0, 10).toLowerCase() : '0x') as Hex, value, invalidData: true }
  }

  const selector = data.slice(0, 10).toLowerCase() as Hex
  try {
    const { functionName, args } = decodeFunctionData({ abi: tokenAbi, data })
    switch (functionName) {
      case 'transfer':
        return { kind: 'token-transfer', chain, token: to, to: lower(args[0]), amount: args[1], value }
      case 'transferFrom':
        return { kind: 'token-transfer', chain, token: to, from: lower(args[0]), to: lower(args[1]), amount: args[2], value }
      case 'approve':
        return { kind: 'token-approval', chain, token: to, spender: lower(args[0]), amount: args[1], via: 'approve', value }
      case 'increaseAllowance':
        return { kind: 'token-approval', chain, token: to, spender: lower(args[0]), amount: args[1], via: 'increaseAllowance', value }
      case 'setApprovalForAll':
        return { kind: 'operator-approval', chain, token: to, operator: lower(args[0]), approved: args[1], value }
    }
  } catch {
    // Some tokens pad short calldata and pay anyway, so a broken token call must not pass as a generic one.
    if (tokenSelectors.has(selector)) return { kind: 'contract-call', chain, to, selector, value, malformed: true }
  }
  return { kind: 'contract-call', chain, to, selector, value }
}

/** Two transactions with the same one do the same thing. They can still have different fees. */
export const callHash = (tx: Pick<TxRequest, 'to' | 'value' | 'data'>): Hex => keccak256(concatHex([tx.to ?? '0x', numberToHex(tx.value ?? 0n, { size: 32 }), tx.data ?? '0x']))

/** What is needed to find out later what became of a transaction. From the signed bytes, because a signer can fill in its own nonce. */
export function identify(signed: Hex): { nonce?: number; callHash?: Hex } {
  try {
    const tx = parseTransaction(signed)
    return { nonce: tx.nonce, callHash: callHash(tx) }
  } catch {
    return {} // a format that viem does not know
  }
}

type AnyTypedData = Pick<TypedDataDefinition, 'domain' | 'primaryType' | 'message'> & { types?: unknown }

type Field = { name: string; type: string }

const fields = (def: string): Field[] => def.split(', ').map((f) => ({ type: f.split(' ')[0], name: f.split(' ')[1] }))
const EIP3009 = fields('address from, address to, uint256 value, uint256 validAfter, uint256 validBefore, bytes32 nonce')
const PERMIT = fields('address owner, address spender, uint256 value, uint256 nonce, uint256 deadline')
const DAI_PERMIT = fields('address holder, address spender, uint256 nonce, uint256 expiry, bool allowed')
const DETAILS = fields('address token, uint160 amount, uint48 expiration, uint48 nonce')
const PERMIT_SINGLE = fields('PermitDetails details, address spender, uint256 sigDeadline')
const PERMIT_BATCH = fields('PermitDetails[] details, address spender, uint256 sigDeadline')
const TOKEN = fields('address token, uint256 amount')
const TRANSFER = fields('TokenPermissions permitted, address spender, uint256 nonce, uint256 deadline')
const TRANSFER_BATCH = fields('TokenPermissions[] permitted, address spender, uint256 nonce, uint256 deadline')

const same = (actual: unknown, expected: Field[]) =>
  Array.isArray(actual) && actual.length === expected.length && expected.every((e, i) => actual[i]?.name === e.name && actual[i]?.type === e.type)

/** Throws on anything that is not an unsigned integer: a negative amount would give budget back. */
function uint(v: any): bigint {
  const n = BigInt(v)
  if (n < 0n || n > MAX_UINT256) throw new Error('txfence: amount out of range')
  return n
}

/**
 * Messages that can move funds. They are signed only when they decode into a payment or an approval:
 * listing the domain, or asking a person to approve something we cannot read, is not enough.
 */
export const movesFunds = (primaryType: string) => /^(permit|transferwithauthorization$|receivewithauthorization$)/i.test(primaryType)

/**
 * Recognises signatures that move funds without a transaction from this account: EIP-2612 and DAI permits,
 * Permit2 allowances and transfers (single, batch, with a witness) and EIP-3009 authorizations (x402).
 * A batch carries several intents in one signature.
 *
 * The struct definitions must match the standards exactly. Only declared fields are hashed, so a value read
 * from an undeclared field, or under another type, would not be what gets signed.
 */
export function decodeTypedDataAll(td: AnyTypedData): Intent[] {
  const domain = (td.domain ?? {}) as { chainId?: number | bigint; verifyingContract?: Address; name?: string }
  const chain = domain.chainId !== undefined ? `eip155:${domain.chainId}` : undefined
  const verifyingContract = domain.verifyingContract ? lower(domain.verifyingContract) : undefined
  const primaryType = String(td.primaryType)
  if (chain && verifyingContract) {
    try {
      const intents = decodeFunds(chain, verifyingContract, primaryType, (td.types ?? {}) as Record<string, Field[]>, (td.message ?? {}) as Record<string, any>)
      if (intents?.length) return intents
    } catch {
      // Malformed values: report it as unreadable below, which is refused.
    }
  }
  return [{ kind: 'typed-data', chain, verifyingContract, domainName: domain.name, primaryType }]
}

function decodeFunds(chain: string, contract: Address, primaryType: string, types: Record<string, Field[]>, message: Record<string, any>): Intent[] | undefined {
  const struct = types[primaryType]
  const approval = (token: Address, amount: bigint, via: ApprovalVia): Intent => ({ kind: 'token-approval', chain, token, spender: lower(message.spender), amount, via, value: 0n })

  switch (primaryType) {
    case 'TransferWithAuthorization':
    case 'ReceiveWithAuthorization':
      if (!same(struct, EIP3009)) return
      return [{ kind: 'token-transfer', chain, token: contract, from: lower(message.from), to: lower(message.to), amount: uint(message.value), value: 0n, via: 'eip3009' }]
    case 'Permit':
      if (same(struct, PERMIT)) return [approval(contract, uint(message.value), 'permit')]
      // DAI style: a flag instead of an amount, and true means unlimited.
      if (same(struct, DAI_PERMIT)) return [approval(contract, message.allowed === false ? 0n : MAX_UINT256, 'permit')]
      return
    case 'PermitSingle':
    case 'PermitBatch': {
      const batch = primaryType === 'PermitBatch'
      if (!same(struct, batch ? PERMIT_BATCH : PERMIT_SINGLE) || !same(types.PermitDetails, DETAILS)) return
      const details: any[] = batch ? message.details : [message.details]
      return details.map((d) => approval(lower(d.token), uint(d.amount), 'permit2'))
    }
    case 'PermitTransferFrom':
    case 'PermitBatchTransferFrom':
    case 'PermitWitnessTransferFrom':
    case 'PermitBatchWitnessTransferFrom': {
      const batch = primaryType.startsWith('PermitBatch')
      const hasWitness = primaryType.includes('Witness')
      const head = hasWitness && Array.isArray(struct) && struct.length === 5 ? struct.slice(0, 4) : struct
      if (!same(head, batch ? TRANSFER_BATCH : TRANSFER) || !same(types.TokenPermissions, TOKEN)) return
      if (hasWitness && struct.length !== 5) return
      // x402 pays through a shared proxy as spender; the witness says who the proxy must pay.
      const payTo = hasWitness ? { payTo: witnessPayee(struct[4], types, message) } : {}
      const permitted: any[] = batch ? message.permitted : [message.permitted]
      return permitted.map((p) => ({ ...approval(lower(p.token), uint(p.amount), 'permit2-transfer'), ...payTo }) as Intent)
    }
  }
}

function witnessPayee(field: Field, types: Record<string, Field[]>, message: Record<string, any>): Address | null {
  const declared = Object.hasOwn(types, field.type) && types[field.type].some((f) => f.name === 'to' && f.type === 'address')
  return declared ? lower(message[field.name].to) : null
}

/** First intent of a typed-data message. Batches carry more than one: use `decodeTypedDataAll`. */
export const decodeTypedData = (td: AnyTypedData): Intent => decodeTypedDataAll(td)[0]
