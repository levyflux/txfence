import { bytesToHex, concat, decodeAbiParameters, encodeFunctionData, isAddress, pad, parseAbi, toEventSelector, zeroAddress, type Address, type Hex, type Log, type PublicClient } from 'viem'
import { MAX_UINT160, MAX_UINT256 } from './decode.js'
import type { AssetChange, SimulatedApproval } from './evaluate.js'
import { NATIVE_PLACEHOLDER } from './evaluate.js'
import { reason } from './reason.js'

export interface SimulationResult {
  reverted: boolean
  revertReason?: string
  /**
   * Net balance changes of the signing account. Native coin appears as 0xeeee…eeee, as the logs or the balance of the account
   * show it, whichever shows more leaving. NFTs and ERC-1155 tokens have an `id`, and each one is netted on its own.
   */
  changes: AssetChange[]
  /** What the account lets others take at the end of the transaction. Missing if the simulator does not report approvals: then they are not checked. */
  approvals?: SimulatedApproval[]
  /**
   * Token contracts that log tokens of the account leaving in a way that cannot be read, such as an ERC-1155 batch with
   * fewer ids than amounts. Something may leave that `changes` does not show, so `simulation.onUnavailable` decides.
   */
  unreadable?: Address[]
  /**
   * Why the simulation cannot tell all native coin that leaves the account, if it cannot. `changes` then has the native coin
   * that it saw leave. The fence decides about the rest with `simulation.onUnavailable`, and still checks `changes`.
   */
  nativeUnverified?: string
}

export interface Simulator {
  simulate(input: { account: Address; chainId: number; to: Address; value: bigint; data?: Hex }): Promise<SimulationResult>
}

const TRANSFER = toEventSelector('Transfer(address,address,uint256)')
const TRANSFER_SINGLE = toEventSelector('TransferSingle(address,address,address,uint256,uint256)')
const TRANSFER_BATCH = toEventSelector('TransferBatch(address,address,address,uint256[],uint256[])')
const APPROVAL = toEventSelector('Approval(address,address,uint256)')
const APPROVAL_FOR_ALL = toEventSelector('ApprovalForAll(address,address,bool)')
// Permit2: approve() and permit() set an allowance, lockdown() takes one back. Using an allowance up is not reported (see `raised`).
const PERMIT2_APPROVAL = toEventSelector('Approval(address,address,address,uint160,uint48)')
const PERMIT2_PERMIT = toEventSelector('Permit(address,address,address,uint160,uint48,uint48)')
const PERMIT2_LOCKDOWN = toEventSelector('Lockdown(address,address,address)')
/** The events that approvalsFromLogs reads, by name. Transfer: an NFT that moves loses its approval. */
const EVENTS = new Map<Hex, string>([
  [APPROVAL, 'Approval'], [APPROVAL_FOR_ALL, 'ApprovalForAll'], [TRANSFER, 'Transfer'],
  [PERMIT2_APPROVAL, 'Permit2 Approval'], [PERMIT2_PERMIT, 'Permit2 Permit'], [PERMIT2_LOCKDOWN, 'Permit2 Lockdown'],
])
const MAX_UINT48 = 2n ** 48n - 1n
const seconds = (n: bigint) => Number(n > MAX_UINT48 ? MAX_UINT48 : n)
const topicAddress = (topic: Hex) => `0x${topic.slice(26)}`.toLowerCase() as Address
const wordAddress = (word: bigint) => `0x${word.toString(16).padStart(64, '0').slice(24)}` as Address
/** The whole 32-byte words of log data, as numbers. */
const words = (data: Hex | undefined) => (data?.slice(2).match(/[0-9a-fA-F]{64}/g) ?? []).map((w) => BigInt(`0x${w}`))

type LogLike = Pick<Log, 'address' | 'topics' | 'data'>

/**
 * A person gets to see what comes of a log, so a node must not be able to put text there. The group in the pattern for the
 * data does not capture: one that does throws at some megabytes, and then a contract could make the simulation fail.
 */
function wellFormed(log: LogLike, event: string): void {
  if (!isAddress(log.address, { strict: false })) throw new Error(`txfence: the address of a ${event} log is not an address`)
  if (!log.topics.every((t) => /^0x[0-9a-fA-F]{64}$/.test(t)) || !/^0x(?:[0-9a-fA-F]{2})*$/.test(log.data ?? '0x')) throw new Error(`txfence: a ${event} log is not in hex`)
}

/**
 * Net balance changes of `account`, read from transfer logs.
 * - ERC-20 `Transfer`: the amount is in the data.
 * - ERC-721 `Transfer`: the id is a fourth topic, and the NFT counts as one.
 * - ERC-1155 `TransferSingle` and `TransferBatch`: ids and amounts are in the data.
 * - With `traceTransfers`, nodes also report native coin as Transfer logs from 0xeeee…eeee.
 * NFTs and ERC-1155 tokens are netted per id, so swapping one for another of the same collection is one out and one in.
 * Leaves out an ERC-1155 transfer whose ids and amounts it cannot read: `unreadableFromLogs` names the contracts that log
 * one of tokens leaving. Throwing instead would let any contract make the whole simulation fail.
 */
export function changesFromLogs(account: Address, logs: LogLike[]): AssetChange[] {
  return transfersOf(account, logs).changes
}

/**
 * The token contracts that log tokens of `account` leaving in a way that cannot be read: an ERC-1155 transfer whose ids
 * and amounts do not decode, or a batch whose ids and amounts differ in number. Tokens may leave that `changesFromLogs` does
 * not show.
 */
export function unreadableFromLogs(account: Address, logs: LogLike[]): Address[] {
  return transfersOf(account, logs).unreadable
}

function transfersOf(account: Address, logs: LogLike[]): { changes: AssetChange[]; unreadable: Address[] } {
  const self = account.toLowerCase()
  const net = new Map<string, AssetChange>()
  const unreadable = new Set<Address>()
  const add = (token: Address, id: bigint | undefined, from: Address, to: Address, amount: bigint) => {
    const key = id === undefined ? token : `${token}:${id}`
    const change = net.get(key) ?? { token, ...(id !== undefined && { id }), diff: 0n }
    if (from === self) change.diff -= amount
    if (to === self) change.diff += amount
    net.set(key, change)
  }
  for (const log of logs) {
    const [sig, t1, t2, t3] = log.topics
    if (sig === TRANSFER && t1 && t2) {
      const [from, to] = [topicAddress(t1), topicAddress(t2)]
      if (from !== self && to !== self) continue
      wellFormed(log, 'Transfer')
      const token = log.address.toLowerCase() as Address
      if (t3) add(token, BigInt(t3), from, to, 1n)
      else add(token, undefined, from, to, log.data && log.data !== '0x' ? BigInt(log.data.slice(0, 66)) : 0n)
    } else if ((sig === TRANSFER_SINGLE || sig === TRANSFER_BATCH) && t2 && t3) {
      const [from, to] = [topicAddress(t2), topicAddress(t3)]
      if (from !== self && to !== self) continue
      wellFormed(log, sig === TRANSFER_SINGLE ? 'TransferSingle' : 'TransferBatch')
      const token = log.address.toLowerCase() as Address
      const moved = erc1155(sig === TRANSFER_BATCH, log.data)
      if (moved) for (const [id, amount] of moved) add(token, id, from, to, amount)
      else if (from === self && to !== self) unreadable.add(token)
    }
  }
  return { changes: [...net.values()].filter((c) => c.diff !== 0n), unreadable: [...unreadable] }
}

/** Ids and amounts of an ERC-1155 transfer, or undefined if they cannot be read. */
function erc1155(batch: boolean, data: Hex): [bigint, bigint][] | undefined {
  try {
    if (!batch) return [decodeAbiParameters([{ type: 'uint256' }, { type: 'uint256' }], data) as [bigint, bigint]]
    const [ids, amounts] = decodeAbiParameters([{ type: 'uint256[]' }, { type: 'uint256[]' }], data)
    // A token that does not compare the lengths may move tokens and log both arrays as it was given them.
    return ids.length === amounts.length ? ids.map((id, i) => [id, amounts[i]]) : undefined
  } catch {
    return undefined
  }
}

/**
 * What `account` lets others take at the end of these logs: the last approval of each token and spender, unless it was taken
 * back (an allowance of 0, ApprovalForAll false, an NFT approved for the zero address, a Permit2 lockdown).
 * - ERC-20 `Approval`: an allowance. Many tokens report one also when `transferFrom` uses an allowance up, so `viemSimulator`
 *   keeps only those that grew. A simulator of your own should do the same, or report them all.
 * - ERC-721 `Approval`, with the id as a fourth topic: one NFT, until it moves. `ApprovalForAll`: every NFT of the contract,
 *   ERC-721 or ERC-1155.
 * - Permit2 `Approval` and `Permit`: an allowance at Permit2, as given. Permit2 does not report when it is used up, so
 *   `viemSimulator` reads what is left.
 * An amount it cannot read counts as the most that it could be.
 */
export function approvalsFromLogs(account: Address, logs: LogLike[]): SimulatedApproval[] {
  const self = account.toLowerCase()
  const given = new Map<string, SimulatedApproval>()
  const set = (key: string, approval: SimulatedApproval | false) => {
    given.delete(key) // one given again goes to the end
    if (approval) given.set(key, approval)
  }
  for (const log of logs) {
    const [sig, owner, t2, t3] = log.topics
    if (!owner || topicAddress(owner) !== self || !sig || !EVENTS.has(sig)) continue
    wellFormed(log, EVENTS.get(sig)!)
    const at = log.address.toLowerCase() as Address
    const [first, second] = words(log.data)
    if (sig === PERMIT2_LOCKDOWN) {
      // The token and the spender are in the data.
      if (second !== undefined) set(`permit2:${at}:${wordAddress(first)}:${wordAddress(second)}`, false)
      continue
    }
    if (!t2) continue
    if (sig === APPROVAL && !t3) {
      const amount = first ?? MAX_UINT256
      set(`allowance:${at}:${topicAddress(t2)}`, amount > 0n && { kind: 'allowance', token: at, spender: topicAddress(t2), amount })
    } else if (sig === APPROVAL) {
      const [spender, id] = [topicAddress(t2), BigInt(t3!)]
      set(`nft:${at}:${id}`, spender !== zeroAddress && { kind: 'nft', token: at, spender, id })
    } else if (sig === TRANSFER && t3) {
      // An NFT that moves loses its approval (ERC-721), also where the contract does not report that.
      set(`nft:${at}:${BigInt(t3)}`, false)
    } else if (sig === APPROVAL_FOR_ALL) {
      set(`operator:${at}:${topicAddress(t2)}`, first !== 0n && { kind: 'operator', token: at, spender: topicAddress(t2) })
    } else if ((sig === PERMIT2_APPROVAL || sig === PERMIT2_PERMIT) && t3) {
      const [token, spender, amount] = [topicAddress(t2), topicAddress(t3), first ?? MAX_UINT160]
      const expiration = seconds(second ?? MAX_UINT48)
      set(`permit2:${at}:${token}:${spender}`, amount > 0n && { kind: 'permit2', token, spender, amount, expiration, permit2: at })
    }
  }
  return [...given.values()]
}

/** Whether a log is the native coin of the call itself, `value` from `account` to `to`, as nodes log it with `traceTransfers`. */
function isCallValue(log: LogLike, account: Address, to: Address, value: bigint): boolean {
  const [sig, fromTopic, toTopic] = log.topics
  if (log.address.toLowerCase() !== NATIVE_PLACEHOLDER || sig !== TRANSFER || !fromTopic || !toTopic) return false
  if (topicAddress(fromTopic) !== account.toLowerCase() || topicAddress(toTopic) !== to.toLowerCase()) return false
  return !!log.data && log.data !== '0x' && BigInt(log.data.slice(0, 66)) === value
}

/** Code that returns the balance of the address in its calldata: PUSH1 0, CALLDATALOAD, BALANCE, PUSH1 0, MSTORE, PUSH1 32, PUSH1 0, RETURN. */
const BALANCE_OF = '0x6000353160005260206000f3' as Hex

type SimulatedCall = { status: string; data?: Hex; error?: Error & { shortMessage?: string }; logs?: Log[] }

/** The balance that a call to BALANCE_OF returned, if it did. */
const balanceFrom = (call: SimulatedCall | undefined) => (call?.status === 'success' && /^0x[0-9a-fA-F]{64}$/.test(call.data ?? '') ? BigInt(call.data!) : undefined)

/** What a simulated call that went through shows of native coin, and why that may not be all that left, if it may not. */
type NativeCoin = { changes: AssetChange[]; nativeUnverified?: string }

/** `changes` with `diff` as the change of native coin. */
function withNative(changes: AssetChange[], diff: bigint): AssetChange[] {
  const native = (c: AssetChange) => c.token === NATIVE_PLACEHOLDER
  const all = changes.some(native) ? changes.map((c) => (native(c) ? { ...c, diff } : c)) : [...changes, { token: NATIVE_PLACEHOLDER as Address, diff }]
  return all.filter((c) => !native(c) || c.diff !== 0n)
}

/**
 * The native coin that a call that went through took from the account. The logs and the balance both show it, and the one
 * that shows more leaving counts: a node may log only some native transfers, or none, and code of the account can send its
 * coin in a call without value. A node may also log a transfer that did not happen, or not carry the state of one call to
 * the next, and then the logs are right. (anvil 1.7.1 logs the coin of a call that fails, and none that SELFDESTRUCT sends.)
 * On a chain whose native coin is also an ERC-20 token, such as Celo, a transfer of that token then counts as both: the
 * balance goes down, but the node logs only the token.
 */
function nativeCoin(account: Address, to: Address, value: bigint, logs: Log[], changes: AssetChange[], before?: SimulatedCall, after?: SimulatedCall): NativeCoin {
  const [start, end] = [balanceFrom(before), balanceFrom(after)]
  const logged = changes.find((c) => c.token === NATIVE_PLACEHOLDER)?.diff ?? 0n
  const counted = start !== undefined && end !== undefined && end - start < logged ? withNative(changes, end - start) : changes
  // Some nodes ignore traceTransfers, and on a node that does not carry state from call to call the balance would not show
  // the coin leave either. Without the native log of the call we cannot be sure that we see value moving, so refuse to guess.
  // Look for the log, not for a change: the change is 0 if a contract sends all the coin back, or the account pays itself.
  // And look for the log of this coin: with EIP-7702 code, the account can also send coin of its own from inside the call.
  if (value > 0n && !logs.some((log) => isCallValue(log, account, to, value))) return { changes: counted, nativeUnverified: 'node did not trace native transfers (no log of the native coin of the call)' }
  if (start === undefined || end === undefined) {
    // The code that reads cannot revert, so a read that failed ran out of gas. A read that went through without the balance
    // ran at an address without code: the node did not put the code there.
    const failed = [before, after].some((read) => read && read.status !== 'success')
    return { changes, nativeUnverified: `node did not return the balance of the account (${failed ? 'a read failed, as when the call leaves too little gas for the read after it' : 'stateOverrides unsupported'})` }
  }
  return { changes: counted }
}

/**
 * Whether the node did not answer in time (a timeout, HTTP 408 or 504) or does not serve the method (-32601, -32004), as viem
 * reports it. Then it is not asked again for the call alone, which it would most likely turn down too. Any other error gets
 * the call alone, also one that a transaction can cause, as with a request too large for the node: a transaction must not
 * make the simulation fail by what the reads add to it. Code that stalls only when the reads are there (it gets less gas
 * then) can make the simulation fail, but it can make the call alone fail as well. Errors are known by name, code and
 * status, not by class: they can come from another copy of viem.
 */
function turnsDownAnyCall(error: unknown): boolean {
  for (let e: any = error, depth = 0; e && depth < 10; e = e.cause, depth++) {
    if (e.name === 'TimeoutError' || e.status === 408 || e.status === 504) return true
    if (e.code === -32601 || e.code === -32004) return true // method not found, method not supported
  }
  return false
}

/**
 * Simulates with `eth_simulateV1` and `traceTransfers`, then reads the account's net transfers and the approvals it gives.
 * If the account gives an ERC-20 or Permit2 allowance, it simulates once more, on the same block, to read it (see `raised`).
 * Works on geth ≥ 1.14, reth and anvil. If the node lacks eth_simulateV1, `simulate` throws and the
 * policy's `simulation.onUnavailable` decides (deny by default). Of native coin, it counts what the logs show leaving
 * the account, or what left its balance if more did. For that, the simulation reads the balance before and after the
 * call, with code that it puts at a random address (`stateOverrides`). The result has `nativeUnverified` if that may still
 * not be all: if the balance cannot be read, or the call sends native coin and the node does not log that coin going from
 * the account to `to`. If the node turns down the reads, the call is simulated alone, as without them, and the result has
 * `nativeUnverified`; but if the node did not answer in time or does not serve the method, `simulate` throws. Native coin
 * that a node logs as EIP-7708 has it, from 0xffff…fffe, is not read as native coin yet: it counts as a token.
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
      const tx = { account, to, value, data }
      // The code that reads the balance exists only in this simulation, at an address that nobody can know beforehand.
      const reader = bytesToHex(crypto.getRandomValues(new Uint8Array(20)))
      const read = { to: reader, data: pad(account) }
      let block: SimulatedBlock | undefined
      let turnedDown: string | undefined
      try {
        ;[block] = await client.simulateBlocks({
          blocks: [{ stateOverrides: [{ address: reader, code: BALANCE_OF }], calls: [read, tx, read] }],
          traceTransfers: true,
          validation: false,
        })
      } catch (error) {
        if (turnsDownAnyCall(error)) throw error
        // For example, the call used all the gas and left none for the read after it, or the node does not take state
        // overrides. The call alone, as nodes simulated it before, still shows the rest of what leaves the account.
        ;[block] = await client.simulateBlocks({ blocks: [{ calls: [tx] }], traceTransfers: true, validation: false })
        // In the words of the node, without its URL, as when the simulation fails.
        turnedDown = `node turned down the reads of the balance around the call: ${reason(error)}`
      }
      const calls = (block?.calls ?? []) as SimulatedCall[]
      const [before, call, after] = turnedDown ? [undefined, calls[0]] : calls
      if (!call) throw new Error('txfence: node returned no simulation result')
      const logs = call.logs ?? []
      const { changes: logged, unreadable } = transfersOf(account, logs)
      // A call that did not go through moves no coin and gives no approval.
      const reverted = call.status !== 'success'
      const { changes, nativeUnverified }: NativeCoin = reverted
        ? { changes: logged }
        : turnedDown ? { changes: logged, nativeUnverified: turnedDown } : nativeCoin(account, to, value, logs, logged, before, after)
      const approvals = reverted ? [] : await raised(client, tx, block, logs, approvalsFromLogs(account, logs))
      return {
        reverted,
        revertReason: call.error?.shortMessage ?? call.error?.message,
        changes,
        approvals,
        ...(unreadable.length ? { unreadable } : {}),
        ...(nativeUnverified && { nativeUnverified }),
      }
    },
  }
}

type SimulatedBlock = { number?: bigint | null; parentHash?: Hex; calls?: unknown[] }
/** The block that a simulation ran on, as far as its result tells. Anvil gives a parent hash of 0, so the number counts too. */
const blockOf = (block?: SimulatedBlock) => (block?.number == null ? undefined : `${block.number}:${block.parentHash}`)
/**
 * The number of the block that a simulation ran on top of. Nodes give the block after it, with its hash as the parent
 * hash, as eth_simulateV1 says; anvil gives that block itself, with a parent hash of 0.
 */
const baseOf = (block?: SimulatedBlock) =>
  block?.number == null ? undefined : !block.parentHash || /^0x0*$/.test(block.parentHash) ? block.number : block.number - 1n
const ALLOWANCE = parseAbi(['function allowance(address owner, address spender) view returns (uint256)'])
const PERMIT2_ALLOWANCE = parseAbi(['function allowance(address owner, address token, address spender) view returns (uint160 amount, uint48 expiration, uint48 nonce)'])
/** No honest transaction gives nearly as many allowances. A contract that reports more should not make the node read them all. */
const MOST_READS = 100
/**
 * Code that makes a STATICCALL to the address in the first word of its calldata, with the rest as data, and returns or reverts
 * as that does. So a contract that is asked for an allowance cannot change anything. With an ordinary call, it could use up
 * an allowance that the transaction gave it at another token before that one is read, and nothing would seem to be left.
 * PUSH1 32, CALLDATASIZE, SUB, DUP1, PUSH1 32, PUSH1 0, CALLDATACOPY; PUSH1 0, PUSH1 0, DUP3, PUSH1 0, PUSH1 0, CALLDATALOAD,
 * GAS, STATICCALL; RETURNDATASIZE, PUSH1 0, PUSH1 0, RETURNDATACOPY; RETURNDATASIZE, PUSH1 0, DUP3, PUSH1 36, JUMPI, REVERT,
 * JUMPDEST, RETURN.
 */
const READ_ONLY = '0x60203603806020600037600060008260006000355afa3d600060003e3d600082602457fd5bf3' as Hex
const sameLogs = (a: LogLike[], b: LogLike[]) =>
  a.length === b.length && a.every((log, i) => log.address.toLowerCase() === b[i].address.toLowerCase() && log.data === b[i].data && log.topics.join() === b[i].topics.join())

/**
 * Keeps the ERC-20 and Permit2 allowances that the transaction raised, at what they are after it. Many tokens report Approval
 * also when transferFrom uses an allowance up, and Permit2 does not report that at all, so this simulates the transaction
 * again between reads of each allowance. An allowance that it cannot read is kept as reported. All are kept if there are more
 * than MOST_READS, if this second simulation fails, or if the transaction does not report the same there: a contract may tell
 * the two apart, but not change what it reports without being seen.
 * The second simulation runs on the block of the first (`first`), so that a block landing between them changes nothing
 * that was there before. All are kept if the node does not say which block, or runs it on another one.
 */
async function raised(client: PublicClient, tx: { account: Address; to: Address; value: bigint; data?: Hex }, first: SimulatedBlock | undefined, logs: Log[], approvals: SimulatedApproval[]): Promise<SimulatedApproval[]> {
  const allowances = approvals.filter((a) => a.kind === 'allowance' || a.kind === 'permit2')
  const base = baseOf(first)
  if (!allowances.length || allowances.length > MOST_READS || base === undefined) return approvals
  const reader = bytesToHex(crypto.getRandomValues(new Uint8Array(20)))
  const reads = allowances.map((a) => ({
    to: reader,
    data: a.kind === 'permit2'
      ? concat([pad(a.permit2), encodeFunctionData({ abi: PERMIT2_ALLOWANCE, functionName: 'allowance', args: [tx.account, a.token, a.spender] })])
      : concat([pad(a.token), encodeFunctionData({ abi: ALLOWANCE, functionName: 'allowance', args: [tx.account, a.spender] })]),
  }))
  let block: SimulatedBlock | undefined
  try {
    ;[block] = await client.simulateBlocks({
      blockNumber: base,
      blocks: [{ stateOverrides: [{ address: reader, code: READ_ONLY }], calls: [...reads, tx, ...reads] as (typeof tx)[] }],
      traceTransfers: true,
      validation: false,
    })
  } catch {
    return approvals
  }
  if (blockOf(block) !== blockOf(first)) return approvals
  const calls = (block?.calls ?? []) as SimulatedCall[]
  const again = calls[reads.length]
  if (!again || again.status !== 'success' || !sameLogs(again.logs ?? [], logs)) return approvals
  const read = (call?: SimulatedCall) => (call?.status === 'success' && /^0x[0-9a-fA-F]{64}/.test(call.data ?? '') ? words(call.data) : [])
  return approvals.flatMap((approval): SimulatedApproval[] => {
    if (approval.kind !== 'allowance' && approval.kind !== 'permit2') return [approval]
    const i = allowances.indexOf(approval)
    const [[was, wasUntil], [is, until]] = [read(calls[i]), read(calls[reads.length + 1 + i])]
    if (was === undefined || is === undefined) return [approval]
    if (approval.kind === 'allowance') return is > was ? [{ ...approval, amount: is }] : []
    if (wasUntil === undefined || until === undefined) return [approval]
    // One at Permit2 ends. If it lasts longer than before, it was given anew, also if the amount is the same or less.
    return is > 0n && (is > was || until > wasUntil) ? [{ ...approval, amount: is, expiration: seconds(until) }] : []
  })
}
