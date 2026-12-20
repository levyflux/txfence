import { decodeFunctionData, parseAbi, type Address, type Hex, type TypedDataDefinition } from 'viem'

/** What a transaction or signature request would do, read from the final bytes, never from the caller's claim. */
export type Intent =
  | { kind: 'native-transfer'; chain: string; to: Address; amount: bigint }
  | { kind: 'token-transfer'; chain: string; token: Address; from?: Address; to: Address; amount: bigint; value: bigint }
  | { kind: 'token-approval'; chain: string; token: Address; spender: Address; amount: bigint; via: 'approve' | 'increaseAllowance' | 'permit' | 'permit2'; value: bigint }
  | { kind: 'operator-approval'; chain: string; token: Address; operator: Address; approved: boolean; value: bigint }
  | { kind: 'contract-call'; chain: string; to: Address; selector: Hex; value: bigint }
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
  const value = tx.value ?? 0n
  if (!tx.to) return { kind: 'contract-creation', chain, value }
  const to = lower(tx.to)
  const data = tx.data && tx.data !== '0x' ? tx.data : undefined
  if (!data) return { kind: 'native-transfer', chain, to, amount: value }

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
    // Not a token call, or malformed arguments: fall through to a generic call.
  }
  return { kind: 'contract-call', chain, to, selector, value }
}

type AnyTypedData = Pick<TypedDataDefinition, 'domain' | 'primaryType' | 'message'> & { types?: unknown }

/**
 * Recognises EIP-2612 Permit and Uniswap Permit2 messages as token approvals,
 * because signing them can move funds without a transaction from this account.
 */
export function decodeTypedData(td: AnyTypedData): Intent {
  const domain = (td.domain ?? {}) as { chainId?: number | bigint; verifyingContract?: Address; name?: string }
  const chain = domain.chainId !== undefined ? `eip155:${domain.chainId}` : undefined
  const verifyingContract = domain.verifyingContract ? lower(domain.verifyingContract) : undefined
  const message = (td.message ?? {}) as Record<string, any>
  const primaryType = String(td.primaryType)

  if (chain && verifyingContract) {
    if (primaryType === 'Permit' && message.spender !== undefined && message.value !== undefined) {
      return { kind: 'token-approval', chain, token: verifyingContract, spender: lower(message.spender), amount: BigInt(message.value), via: 'permit', value: 0n }
    }
    if (primaryType === 'PermitSingle' && message.details && message.spender) {
      return { kind: 'token-approval', chain, token: lower(message.details.token), spender: lower(message.spender), amount: BigInt(message.details.amount), via: 'permit2', value: 0n }
    }
    if (primaryType === 'PermitTransferFrom' && message.permitted && message.spender) {
      return { kind: 'token-approval', chain, token: lower(message.permitted.token), spender: lower(message.spender), amount: BigInt(message.permitted.amount), via: 'permit2', value: 0n }
    }
  }
  return { kind: 'typed-data', chain, verifyingContract, domainName: domain.name, primaryType }
}

/** Permit2 batch messages carry several approvals in one signature. */
export function decodeTypedDataAll(td: AnyTypedData): Intent[] {
  const domain = (td.domain ?? {}) as { chainId?: number | bigint; verifyingContract?: Address }
  const message = (td.message ?? {}) as Record<string, any>
  const chain = domain.chainId !== undefined ? `eip155:${domain.chainId}` : undefined
  if (chain && domain.verifyingContract && message.spender) {
    if (td.primaryType === 'PermitBatch' && Array.isArray(message.details)) {
      return message.details.map((d: any) => ({ kind: 'token-approval', chain, token: lower(d.token), spender: lower(message.spender), amount: BigInt(d.amount), via: 'permit2', value: 0n }) as Intent)
    }
    if (td.primaryType === 'PermitBatchTransferFrom' && Array.isArray(message.permitted)) {
      return message.permitted.map((p: any) => ({ kind: 'token-approval', chain, token: lower(p.token), spender: lower(message.spender), amount: BigInt(p.amount), via: 'permit2', value: 0n }) as Intent)
    }
  }
  return [decodeTypedData(td)]
}
