import { z } from 'zod'
import { toFunctionSelector, type Address, type Hex } from 'viem'

/**
 * A txfence policy is plain JSON. Everything not listed is denied.
 * Amounts are integer strings in the asset's base units (wei for native ETH/OKB).
 * Chains use CAIP-2 ids, e.g. "eip155:196" for X Layer mainnet.
 */

const addressSchema = z
  .string()
  .regex(/^0x[0-9a-fA-F]{40}$/, 'expected a 20-byte hex address')
  .transform((a) => a.toLowerCase() as Address)

const uintSchema = z
  .string()
  .regex(/^\d+$/, 'expected an integer string in base units')
  .transform((v) => BigInt(v))

const chainSchema = z.string().regex(/^eip155:\d+$/, 'expected a CAIP-2 chain id like eip155:196')

/** What to do when a rule is broken: refuse, or ask a human. */
const onViolationAction = z.enum(['deny', 'ask'])

const windowSchema = z.object({
  /** Rolling window length in seconds. */
  seconds: z.number().int().positive(),
  /** Maximum total outflow inside the window, base units. */
  max: uintSchema,
})

const assetSchema = z.object({
  id: z.string().min(1),
  chain: chainSchema,
  /** Token contract. Omit for the chain's native coin. */
  address: addressSchema.optional(),
  /** Only for readable messages; limits stay in base units. */
  decimals: z.number().int().min(0).max(36).optional(),
  /** Hard cap for a single transfer, approval or simulated outflow. */
  perTx: uintSchema.optional(),
  /** Amounts above this need human approval even when under perTx. */
  askAbove: uintSchema.optional(),
  windows: z.array(windowSchema).default([]),
})

const recipientSchema = z.object({
  /** Omit to allow the address on every chain in `chains`. */
  chain: chainSchema.optional(),
  address: addressSchema,
  label: z.string().optional(),
})

const functionSchema = z
  .string()
  .min(1)
  .transform((f) => (/^0x[0-9a-fA-F]{8}$/.test(f) ? (f.toLowerCase() as Hex) : toFunctionSelector(f)))

const contractSchema = z.object({
  chain: chainSchema,
  address: addressSchema,
  label: z.string().optional(),
  /** 4-byte selectors ("0x3593564c") or signatures ("execute(bytes,bytes[],uint256)"). */
  functions: z.array(functionSchema).min(1),
  /** Whether calls may carry native value. */
  allowValue: z.boolean().default(false),
})

const typedDataDomainSchema = z.object({
  chain: chainSchema,
  verifyingContract: addressSchema,
  name: z.string().optional(),
  label: z.string().optional(),
})

export const policySchema = z.object({
  version: z.literal(1),
  chains: z.array(chainSchema).min(1),
  assets: z.array(assetSchema).default([]),
  recipients: z.array(recipientSchema).default([]),
  contracts: z.array(contractSchema).default([]),
  rateLimits: z
    .array(z.object({ seconds: z.number().int().positive(), maxTx: z.number().int().positive() }))
    .default([]),
  approvals: z
    .object({
      /** Allow type(uint256).max style approvals. Off by default. */
      allowUnlimited: z.boolean().default(false),
    })
    .default({ allowUnlimited: false }),
  onViolation: z
    .object({
      unknownRecipient: onViolationAction.default('deny'),
      unknownContract: onViolationAction.default('deny'),
      unknownAsset: onViolationAction.default('deny'),
      overLimit: onViolationAction.default('deny'),
    })
    .default({ unknownRecipient: 'deny', unknownContract: 'deny', unknownAsset: 'deny', overLimit: 'deny' }),
  simulation: z
    .object({
      /**
       * When a simulator is configured but cannot run (RPC error, unsupported method). Also for native coin, when it cannot
       * tell all that leaves the account: the rest of what it shows is still checked.
       */
      onUnavailable: z.enum(['deny', 'ask', 'allow']).default('deny'),
      /** When the simulated transaction reverts. */
      onRevert: z.enum(['deny', 'ask', 'allow']).default('deny'),
    })
    .default({ onUnavailable: 'deny', onRevert: 'deny' }),
  messages: z
    .object({
      /** personal_sign / signMessage. */
      personal: z.enum(['deny', 'ask', 'allow']).default('deny'),
      /** EIP-712 domains that may be signed. Permit-style messages are checked as approvals instead. */
      typedDataDomains: z.array(typedDataDomainSchema).default([]),
      /** Any other EIP-712 message. */
      otherTypedData: z.enum(['deny', 'ask']).default('deny'),
    })
    .default({ personal: 'deny', typedDataDomains: [], otherTypedData: 'deny' }),
})

export type PolicyInput = z.input<typeof policySchema>
export type Policy = z.output<typeof policySchema>
export type AssetRule = Policy['assets'][number]
export type ContractRule = Policy['contracts'][number]

const parsed = new WeakSet<object>()
export const isParsedPolicy = (p: unknown): p is Policy => typeof p === 'object' && p !== null && parsed.has(p)

/** Parse and validate a policy. Throws a readable error listing every problem. */
export function parsePolicy(input: unknown): Policy {
  if (isParsedPolicy(input)) return input
  const result = policySchema.safeParse(input)
  if (!result.success) {
    const lines = result.error.issues.map((i) => `  ${i.path.join('.') || '(root)'}: ${i.message}`)
    throw new Error(`Invalid txfence policy:\n${lines.join('\n')}`)
  }
  const policy = result.data
  const ids = new Set<string>()
  for (const asset of policy.assets) {
    if (ids.has(asset.id)) throw new Error(`Invalid txfence policy:\n  assets: duplicate id "${asset.id}"`)
    ids.add(asset.id)
    if (!policy.chains.includes(asset.chain))
      throw new Error(`Invalid txfence policy:\n  assets.${asset.id}: chain ${asset.chain} is not in chains`)
  }
  parsed.add(policy)
  return policy
}

export const caip2 = (chainId: number | bigint) => `eip155:${chainId}`
