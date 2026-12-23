import { isAddress, toEventSelector, type Address, type Hex, type Log, type PublicClient } from 'viem'
import type { AssetChange } from './evaluate.js'
import { NATIVE_PLACEHOLDER } from './evaluate.js'

export interface SimulationResult {
  reverted: boolean
  revertReason?: string
  /** Net balance changes of the signing account. Native coin appears as 0xeeee…eeee. */
  changes: AssetChange[]
}

export interface Simulator {
  simulate(input: { account: Address; chainId: number; to: Address; value: bigint; data?: Hex }): Promise<SimulationResult>
}

const TRANSFER = toEventSelector('Transfer(address,address,uint256)')
const topicAddress = (topic: Hex) => `0x${topic.slice(26)}`.toLowerCase() as Address

/**
 * Net per-token balance changes of `account`, read from Transfer logs.
 * ERC-20 transfers carry the amount in data; ERC-721 transfers carry the token id as a fourth topic
 * and count as one unit, so moving any NFT shows up as an outflow of that collection.
 * With `traceTransfers`, nodes also emit native-coin movements as Transfer logs from 0xeeee…eeee.
 */
export function changesFromLogs(account: Address, logs: Pick<Log, 'address' | 'topics' | 'data'>[]): AssetChange[] {
  const self = account.toLowerCase()
  const net = new Map<string, bigint>()
  for (const log of logs) {
    const [sig, fromTopic, toTopic, idTopic] = log.topics
    if (sig !== TRANSFER || !fromTopic || !toTopic) continue
    const from = topicAddress(fromTopic)
    const to = topicAddress(toTopic)
    if (from !== self && to !== self) continue
    // A person gets to see it, so a node must not be able to put text there.
    if (!isAddress(log.address, { strict: false })) throw new Error('txfence: the address of a Transfer log is not an address')
    const amount = idTopic ? 1n : log.data && log.data !== '0x' ? BigInt(log.data.slice(0, 66)) : 0n
    const token = log.address.toLowerCase()
    let diff = net.get(token) ?? 0n
    if (from === self) diff -= amount
    if (to === self) diff += amount
    net.set(token, diff)
  }
  return [...net].filter(([, d]) => d !== 0n).map(([token, diff]) => ({ token: token as Address, diff }))
}

/** Whether a log is native coin leaving `account`, as nodes log it with `traceTransfers`. */
function nativeLeaves(account: Address, log: Pick<Log, 'address' | 'topics'>): boolean {
  const [sig, fromTopic] = log.topics
  return log.address.toLowerCase() === NATIVE_PLACEHOLDER && sig === TRANSFER && !!fromTopic && topicAddress(fromTopic) === account.toLowerCase()
}

/**
 * Simulates with `eth_simulateV1` and `traceTransfers`, then reads the account's net transfers.
 * Works on geth ≥ 1.14, reth and anvil. If the node lacks eth_simulateV1, `simulate` throws and the
 * policy's `simulation.onUnavailable` decides (deny by default). It also throws if the call sends native coin
 * and the node does not log it leaving the account, because then the node does not trace native transfers.
 */
export function viemSimulator(clients: PublicClient | Record<number, PublicClient>): Simulator {
  const pick = (chainId: number): PublicClient => {
    if ('request' in clients) return clients as PublicClient
    const client = (clients as Record<number, PublicClient>)[chainId]
    if (!client) throw new Error(`txfence: no simulation client for chain ${chainId}`)
    return client
  }
  return {
    async simulate({ account, chainId, to, value, data }) {
      const client = pick(chainId)
      const actual = await client.getChainId()
      if (actual !== chainId) throw new Error(`txfence: simulation client is on chain ${actual}, transaction is for ${chainId}`)
      const [block] = await client.simulateBlocks({
        blocks: [{ calls: [{ account, to, value, data }] }],
        traceTransfers: true,
        validation: false,
      })
      const call = block?.calls?.[0] as { status: string; error?: Error & { shortMessage?: string }; logs?: Log[] } | undefined
      if (!call) throw new Error('txfence: node returned no simulation result')
      const logs = call.logs ?? []
      const changes = changesFromLogs(account, logs)
      // Some nodes ignore traceTransfers. Without the native log we cannot see value moving, so refuse to guess.
      // Look for the log, not for a change: the change is 0 if a contract sends all the coin back, or the account pays itself.
      if (value > 0n && call.status === 'success' && !logs.some((log) => nativeLeaves(account, log))) {
        throw new Error('txfence: node did not trace native transfers (traceTransfers unsupported)')
      }
      return { reverted: call.status !== 'success', revertReason: call.error?.shortMessage ?? call.error?.message, changes }
    },
  }
}
