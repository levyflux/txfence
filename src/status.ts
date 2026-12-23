import { isAddressEqual, TransactionNotFoundError, TransactionReceiptNotFoundError, type Address, type Hex, type PublicClient, type Transaction, type TransactionReceipt } from 'viem'
import { canonical, type AuditRecord } from './audit.js'
import { callHash } from './decode.js'

/** A signed transaction from the audit log. */
export interface Signed {
  hash: Hex
  from: Address
  chainId: number
  at: string
  /** What it does. A log in a file has the amounts as strings. */
  intent: any
  /** Logs of txfence 0.1.2 and older have neither this nor `callHash`. */
  nonce?: number
  callHash?: string
}

/** The transactions that a wallet signed. Several wallets can share a log. */
export const signedBy = (from: Address, log: AuditRecord[]): Signed[] =>
  log.flatMap(({ outcome, method, account, intents, result, at, nonce, callHash }) => {
    const intent = intents?.[0] as any
    if (outcome !== 'signed' || method !== 'signTransaction' || account !== from.toLowerCase() || !intent?.chain) return []
    // A database can give a number as text, and null for what an older version did not log.
    return [{ hash: result as Hex, from, chainId: Number(intent.chain.split(':')[1]), at, intent, nonce: /^\d+$/.test(String(nonce)) ? Number(nonce) : undefined, callHash }]
  })

/** Whether two transactions have the same nonce, so that only one of them can get into a block. */
const compete = (a: Signed, b: Signed) => a.chainId === b.chainId && a.nonce !== undefined && a.nonce === b.nonce

/** `callHash` of a transaction that the node gave. */
const callIn = (t: Transaction) => callHash({ ...t, data: t.input })

export interface Status {
  text: string
  /** `reverted` and `replaced` mean that it was not paid and never will be. `pending` and `unknown` mean that it may have been, or still can be. */
  status: 'success' | 'reverted' | 'replaced' | 'pending' | 'unknown'
  /** The transaction that was asked for. If the owner raised its fee in another wallet, the one that counts, and `replaces` is the one asked for. */
  hash: Hex
  replaces?: Hex
  replacedBy?: Hex
  blockNumber?: bigint
  /** How many equal requests led to this one payment, if it is more than one. */
  requests?: number
  /** If this one was not paid: equal ones that were paid or still can be, so that sending it again could pay twice. From the log, the nearest one before and after it. */
  equalPayments?: EqualPayment[]
  /** What the server cannot know, if that matters for this answer. */
  warning?: string
  /** Why it could not be found out. */
  problem?: unknown
}

export interface EqualPayment extends Pick<Status, 'hash' | 'replaces' | 'status'> {
  signedAt: string
  /** Set if nobody can say whether it is equal, because an older version did not log the calldata. */
  maybeEqual?: boolean
}

/** What a look-up needs. */
export interface Sources {
  /** The transactions that the wallet signed, oldest first. */
  read(): Promise<Signed[]>
  /** What `read` leaves out, if anything. */
  gap?: string
  nodeOf(chainId: number): PublicClient
  /** Aborted when the time is up. */
  stop: AbortSignal
}

/**
 * An equal transaction that used the nonce of a payment, but that was not signed here, is mostly the same payment: the owner
 * raised its fee. But a node that is behind can also give a nonce again that the owner has used for an equal payment before.
 * Only the clocks can tell, and they can be wrong. So if the block seems to be older than the signature, nobody here knows
 * whether the payment was made, and this is what to say then. Blocks have their time in whole seconds.
 */
export async function doubt(hash: Hex, signedAt: number, other: Hex, blockNumber: bigint, node: PublicClient): Promise<string | undefined> {
  const { timestamp } = await node.getBlock({ blockNumber })
  if (Number(timestamp) >= Math.floor(signedAt / 1000)) return undefined
  return `Not known: ${hash}. Another transaction has the same nonce, recipient, amount and data, and it is in block ${blockNumber}: ${other}. If the owner raised the fee of this payment in another wallet, that is it, and it was paid. But the block seems to be older than this request, so it can also be an earlier payment, and then this one was not made. Do not send it again before the owner has said which it is.`
}

/** Fails once the time is up. */
export const timeUp = (stop: AbortSignal) => new Promise<never>((_, reject) => { stop.addEventListener('abort', () => reject(stop.reason)) })

/**
 * What became of a transaction. If it was not paid, an equal one may have been: the agent asked again, or it does not know
 * that its first request went through. So this looks for one in both directions, and says that a payment can be sent again
 * only if there is none.
 */
export async function statusOf(tx: Signed, all: Signed[], sources: Sources): Promise<Status> {
  const { nodeOf, stop } = sources
  const late = timeUp(stop)
  const inTime = async <T>(ask: () => Promise<T>) => { stop.throwIfAborted(); return Promise.race([ask(), late]) }
  const read = async () => (all = await inTime(sources.read))
  const notPaid = ({ status }: Status) => status === 'reverted' || status === 'replaced'

  // What became of one also settles the others with its nonce, except for the one that took its place.
  const known: (Signed & { replacedBy?: Hex })[] = []
  const isSettled = (t: Signed) => known.some((k) => t.hash === k.hash || (compete(t, k) && t.hash !== k.replacedBy))
  const lookUp = async (t: Signed): Promise<Status> => {
    try {
      const found = await inTime(() => outcomeOf(t, all, { ...sources, read }))
      known.push({ ...t, replacedBy: found.replacedBy })
      return found
    } catch (problem) {
      known.push({ ...t, nonce: undefined }) // says nothing about the others
      return { text: `Not known: ${t.hash}. It could not be looked up. That says nothing about the payment: it can still go through, so do not send it again. Look again later.`, status: 'unknown', hash: t.hash, problem }
    }
  }

  const result = await lookUp(tx)
  if (!notPaid(result)) return { ...result, text: [result.text, result.warning].filter(Boolean).join(' ') }

  /** Versions up to 0.1.2 did not log the calldata. The node may still have it. */
  const callOf = async (t: Signed) => t.callHash ?? inTime(() => nodeOf(t.chainId).getTransaction({ hash: t.hash })).then((found) => callIn(found as Transaction), () => undefined)
  const [call, intent] = [await callOf(tx), canonical(tx.intent)]
  /** Whether it does the same as `tx`. Undefined if nobody can say. */
  const isEqual = async (t: Signed) => {
    if (t.chainId !== tx.chainId) return false
    if (t.callHash && call) return t.callHash === call
    if (canonical(t.intent) !== intent) return false
    if (t.intent.kind === 'native-transfer') return true // has no calldata
    const other = await callOf(t)
    return other && call ? other === call : undefined
  }

  const named: EqualPayment[] = [], texts = [result.text]
  const name = (payment: EqualPayment, when: string) => {
    const { hash, status, replaces, signedAt, maybeEqual } = payment
    named.push(payment)
    texts.push(`${maybeEqual ? 'Another' : 'An equal'} payment that was signed ${when}, at ${signedAt}, ${status === 'success' ? 'was made' : 'may have been made or can still go through'}: ${replaces ? `${replaces}, as ${hash} with another fee` : hash}.`)
    if (maybeEqual) texts.push('It may be an equal one, but an older version of txfence did not log the calldata to compare.')
  }
  /** Names the nearest one. If nobody can say whether that is equal, it goes on until it has found one that is. */
  const lookFor = async (when: string, others: Iterable<Signed> | AsyncIterable<Signed>) => {
    let unsure = 0
    for await (const other of others) {
      if (isSettled(other)) continue
      const equal = await isEqual(other)
      if (equal === false) continue
      if (!equal && unsure) { unsure++; continue }
      const found = await lookUp(other)
      if (notPaid(found)) continue
      name({ hash: found.hash, replaces: found.replaces, status: found.status, signedAt: other.at, maybeEqual: equal ? undefined : true }, when)
      if (equal) break
      unsure = 1
    }
    if (unsure > 1) texts.push(`${unsure - 1} more that ${unsure > 2 ? 'were' : 'was'} signed ${when} may be equal too, for the same reason.`)
  }

  const at = all.findIndex((t) => t.hash === tx.hash)
  const [before, after] = [all.slice(0, at).reverse(), all.slice(at + 1)]
  const seen = new Set(all.map((t) => t.hash))
  /** Also those that another session signs in the meantime: a payment is in the log before it is sent. A database may not have it as the last one. */
  async function* later() {
    for (let more = after; ; ) {
      yield* more
      await read()
      more = all.filter((t) => !seen.has(t.hash))
      if (!more.length) return
      for (const { hash } of more) seen.add(hash)
    }
  }
  let warning = sources.gap
  await lookFor('earlier', before)
  await lookFor('later', later()).catch(() => { warning = `${warning ? `${warning} ` : ''}The audit log could not be read again, so there may be newer payments.` })

  if (warning) texts.push(warning)
  if (named.length) texts.push('Send this one again only if you want to pay in addition to that.')
  else if (warning) texts.push('Send this one again only if you are sure that no equal payment was made.')
  else if (result.status === 'replaced') texts.push('This payment can be sent again.')
  return { ...result, text: texts.join(' '), equalPayments: named.length ? named : undefined, warning }
}

const unless = (missing: new (...args: any[]) => Error) => (error: unknown) => {
  if (error instanceof missing) return undefined
  throw error
}

/**
 * That a transaction was not paid is a conclusion from what is in a block, never from what is missing: the node may be
 * behind, or may never have had it while another node does. Even a used nonce is not enough, because the owner may have
 * raised the fee of this payment in another wallet, and then it was paid.
 */
async function outcomeOf(tx: Signed, all: Signed[], { read, gap, nodeOf, stop }: Sources): Promise<Status> {
  const { hash, from, chainId } = tx
  const node = nodeOf(chainId)
  const receiptOf = async (hash: Hex) => {
    const receipt = await node.getTransactionReceipt({ hash }).catch(unless(TransactionReceiptNotFoundError))
    if (receipt && !receipt.status) throw new Error('the receipt does not say whether the transaction failed')
    return receipt
  }
  const settled = ({ status, blockNumber, transactionHash }: TransactionReceipt, raised = false): Status => {
    // Equal requests can lead to the same transaction, or to several of which only one can get into a block.
    const same = all.filter((t) => t.hash === hash || (compete(t, tx) && t.callHash && t.callHash === tx.callHash))
    const requests = status === 'success' && same.length > 1 ? same.length : undefined
    const text = [
      `${status === 'success' ? 'Confirmed' : 'Reverted'} in block ${blockNumber}: ${transactionHash}.`,
      raised && `It took the place of ${hash}: same recipient, amount and data, different fee.`,
      raised && (gap ? 'It may have been sent for another request.' : 'This server has no record of it, so the owner sent it in another wallet, or another program has the same key.'),
      status === 'reverted' && 'It failed on chain, so nothing was paid except the network fee.',
      requests && `${requests} equal requests led to this payment, and it was made only once.`,
    ]
    return { text: text.filter(Boolean).join(' '), status, hash: transactionHash, blockNumber, requests, ...(raised && { replaces: hash, warning: gap }) }
  }
  const unknown = (text: string, problem?: unknown): Status => ({ text, status: 'unknown', hash, problem })

  const own = await receiptOf(hash)
  if (own) return settled(own)

  const [seen, used, nodeChain] = await Promise.all([
    node.getTransaction({ hash }).catch(unless(TransactionNotFoundError)) as Promise<Transaction | undefined>,
    node.getTransactionCount({ address: from }),
    node.getChainId(),
  ])
  // On another chain, other transactions have the same nonces.
  if (nodeChain !== chainId) throw new Error(`the node is on chain ${nodeChain}, not on ${chainId}`)

  // What an older version did not log is in the transaction, as long as the node has it.
  const nonce = tx.nonce ?? seen?.nonce
  const call = tx.callHash ?? (seen && callIn(seen))
  if (nonce === undefined || !call) return unknown(`Not known: ${hash}. The node does not have it, and an older version of txfence signed it, which did not log its nonce. Do not send it again before the owner has looked up the wallet in a block explorer.`)

  const mined = seen && seen.blockNumber !== null ? seen : undefined
  if (!mined && used <= nonce) {
    if (!seen) return unknown(`Not known yet: ${hash}. The node does not have it, but it can still go through, so do not send it again. Look again later, for example after the next transaction from this wallet.`)
    return { text: `Not confirmed yet: ${hash}. It can still go through, so do not send it again. Look again later.`, status: 'pending', hash }
  }

  // The nonce is used, so find out by what.
  let problem: unknown
  const rivals = all.filter((t) => compete(t, tx))
  const user = mined ?? (await userOf(nonce, from, rivals, node, stop).catch((error) => { problem = error; return undefined }))
  if (!user) return unknown(`Not known: ${hash}. Its nonce, ${nonce}, is used, but the node cannot show by which transaction. If the owner raised the fee of this payment in another wallet, it was paid. Do not send it again before the owner has looked up the wallet in a block explorer.`, problem)

  const blockNumber = user.blockNumber!
  // If it does the same, and nobody asked for it here, it is this payment, for which the owner raised the fee.
  // Another session may have asked for it a moment ago. It is in a block, so by now it would be in the log.
  const raised = user.hash !== hash && callIn(user) === call && !(await read()).some((t) => t.hash === user.hash)
  if (user.hash !== hash && !raised) return { text: `Not executed, and never will be: ${hash}. Another transaction from this wallet took its place in block ${blockNumber}: ${user.hash}.`, status: 'replaced', hash, replacedBy: user.hash, blockNumber }
  const receipt = await receiptOf(user.hash)
  // If that one failed, nothing was paid either way.
  const unsure = raised && receipt?.status === 'success' && (await doubt(hash, Date.parse(tx.at), user.hash, blockNumber, node))
  if (unsure) return unknown(unsure)
  if (receipt) return settled(receipt, raised)
  return unknown(`Not known: ${hash}. It is in block ${blockNumber}${raised ? `, as ${user.hash} with another fee` : ''}, but the node cannot show whether it failed. Do not send it again before that is clear: look again later, or let the owner look it up in a block explorer.`)
}

/** The transaction in a block that used a nonce. Throws if the node has forgotten that part of the past. */
async function userOf(nonce: number, from: Address, rivals: Signed[], node: PublicClient, stop: AbortSignal): Promise<Transaction | undefined> {
  const isIt = (t: Transaction | undefined) => t !== undefined && t.nonce === nonce && t.blockNumber !== null && isAddressEqual(t.from, from)
  // One request, but not every node has this method.
  const direct = (await node.getTransaction({ sender: from, nonce }).catch(() => undefined)) as Transaction | undefined
  if (isIt(direct)) return direct
  // The ones from here: a node can still have them when it has forgotten the past. Mostly it is the last one, because after that the nonce was not free any more.
  for (const { hash } of rivals.reverse()) {
    stop.throwIfAborted()
    const rival = (await node.getTransaction({ hash }).catch(unless(TransactionNotFoundError))) as Transaction | undefined
    if (isIt(rival)) return rival
  }

  // Go back in growing steps to a block in which it was still free, then halve the range down to the block that used it.
  // Where the node has forgotten the past, it can still know the blocks after that.
  let [free, taken, step] = [0n, await node.getBlockNumber({ cacheTime: 0 }), 1n]
  let forgotten: unknown
  while (taken - free > 1n) {
    stop.throwIfAborted()
    const blockNumber = step && taken - step > free ? taken - step : (free + taken) / 2n
    const isTaken = await node.getTransactionCount({ address: from, blockNumber }).then((count) => count > nonce, (error) => { forgotten = error })
    if (isTaken) [taken, step] = [blockNumber, step * 2n]
    else [free, step] = [blockNumber, 0n]
  }
  const { transactions } = await node.getBlock({ blockNumber: taken, includeTransactions: true })
  const found = (transactions as Transaction[]).find(isIt)
  if (!found && forgotten) throw forgotten
  return found
}
