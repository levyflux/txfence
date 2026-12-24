import { open, readFile, type FileHandle } from 'node:fs/promises'
import { createHash } from 'node:crypto'
import type { SimulatedApproval } from './evaluate.js'
import { FileLock } from './lock.js'

export const GENESIS = '0'.repeat(64)

/** JSON with bigint as decimal strings and keys in a stable order, so hashes are reproducible. */
export function canonical(value: unknown): string {
  return JSON.stringify(value, (_k, v) => {
    if (typeof v === 'bigint') return v.toString()
    if (v && typeof v === 'object' && !Array.isArray(v)) {
      return Object.fromEntries(Object.keys(v).sort().map((k) => [k, (v as any)[k]]))
    }
    return v
  })
}

const sha256 = (s: string) => createHash('sha256').update(s).digest('hex')

export interface AuditRecord {
  /** ISO time the decision was made. */
  at: string
  /** signTransaction, signTypedData or signMessage. */
  method: string
  account: string
  intents: unknown[]
  verdict: 'allow' | 'ask' | 'deny'
  findings: { code: string; verdict: string; message: string }[]
  /** Present when a human was asked. */
  approval?: { approved: boolean; by?: string; note?: string }
  /** Final outcome. */
  outcome: 'signed' | 'denied' | 'error'
  /** keccak256 of the signed transaction or the signature, when signed. */
  result?: string
  /** Of a signed transaction, read from the signed bytes. Entries of txfence 0.1.2 and older do not have it. */
  nonce?: number
  /** Of a signed transaction: a hash of its recipient, value and calldata, so not of its fee. */
  callHash?: string
  error?: string
  /**
   * Balance changes (`id` for an NFT or ERC-1155 token) and approvals that the simulation saw, tokens it could not read
   * leaving, and why it may not show all native coin that left. Of a long list, the first entries, and in `omitted` how many
   * more there were.
   */
  simulation?: {
    ran: boolean
    reverted?: boolean
    changes?: { token: string; id?: bigint; diff: bigint }[]
    approvals?: SimulatedApproval[]
    unreadable?: string[]
    omitted?: { changes?: number; approvals?: number; unreadable?: number }
    nativeUnverified?: string
    error?: string
  }
}

export interface AuditEntry extends AuditRecord {
  seq: number
  prev: string
  hash: string
}

export interface AuditSink {
  /**
   * Has to reject if the record was not kept. Then nobody gets the signature that it is about. `signal` is aborted if the
   * caller has given up: a sink that had to wait should look at it before it keeps the record, and reject then as well.
   */
  append(record: AuditRecord, opts?: { signal?: AbortSignal }): Promise<AuditEntry>
  /** Every record whose `append` is done, also by other servers, with all its fields, oldest first. Amounts can be decimal strings. With it, the MCP server knows payments from before a restart. */
  read?(): Promise<AuditRecord[]>
}

/** The last line that is not empty in the first `end` bytes of a file, up to there. Reads from the end, so a long file takes no longer. */
async function lastLine(file: FileHandle, end: number): Promise<string> {
  for (let length = 65_536; ; length *= 4) {
    const start = Math.max(0, end - length)
    const { buffer, bytesRead } = await file.read(Buffer.alloc(end - start), 0, end - start, start)
    const text = buffer.toString('utf8', 0, bytesRead)
    const newline = text.trimEnd().lastIndexOf('\n')
    if (newline >= 0 || start === 0) return text.slice(newline + 1)
  }
}

/**
 * Append-only JSONL file where each line carries the hash of the previous one.
 * Editing, reordering or deleting a line breaks the chain, and `verifyAuditLog` reports where.
 * Anchor the latest hash somewhere you control (a commit, a chat message, a chain) to also detect truncation.
 * Several processes on one machine can write to the same file. They take turns, with a lock next to it.
 */
export class FileAuditLog implements AuditSink {
  /** The last entry from here, and where it ends in the file. */
  private last?: { seq: number; hash: string; line: string; end: number }
  private queue: Promise<unknown> = Promise.resolve()
  private readonly lock: FileLock

  constructor(
    private readonly path: string,
    opts: { lockTimeoutMs?: number } = {},
  ) {
    this.lock = new FileLock(`${path}.lock`, 'audit log', opts.lockTimeoutMs ?? 5000)
  }

  append(record: AuditRecord, { signal }: { signal?: AbortSignal } = {}): Promise<AuditEntry> {
    const next = this.queue.then(() => this.lock.hold(() => {
      if (signal?.aborted) throw new Error('the caller stopped waiting, so the signature was dropped')
      return this.add(record)
    }))
    this.queue = next.catch(() => {})
    return next
  }

  /** Adds an entry after the last one in the file, whoever wrote that. All of it or nothing. */
  private async add(record: AuditRecord): Promise<AuditEntry> {
    const file = await open(this.path, 'a+')
    try {
      const { size } = await file.stat()
      const before = await lastLine(file, size)
      const tail = this.parse(before)
      // If somebody changed or removed the last entry from here, the next one still follows from it. So the chain breaks, and it shows.
      const isIntact = !this.last || (await lastLine(file, this.last.end)) === this.last.line
      const { seq, hash: prev } = isIntact ? tail : this.last!
      const body = { ...record, seq: seq + 1, prev }
      const entry: AuditEntry = { ...body, hash: sha256(canonical(body)) }
      const line = `${canonical(entry)}\n`
      const added = Buffer.from(before && !before.endsWith('\n') ? `\n${line}` : line)
      try {
        // In one go if the system can, because a server that is killed in between leaves half of the line. `appendFile` writes 512 KB at a time.
        for (let done = 0; done < added.length; ) done += (await file.write(added, done)).bytesWritten
      } catch (error) {
        await file.truncate(size).catch(() => {}) // the disk can be full after half of the line
        throw error
      }
      this.last = { seq: entry.seq, hash: entry.hash, line, end: size + added.length }
      return entry
    } finally {
      await file.close()
    }
  }

  private parse(line: string): { seq: number; hash: string } {
    if (!line.trim()) return { seq: 0, hash: GENESIS }
    try {
      const { seq, hash } = JSON.parse(line) as AuditEntry
      if (Number.isSafeInteger(seq) && typeof hash === 'string') return { seq, hash }
    } catch {} // cut off, for example because the power failed
    throw new Error(`txfence: the last line of the audit log is not a whole entry (${this.path}). Nothing is signed until the owner has looked at it and removed it.`)
  }

  /** Does not check the hash chain: `verifyAuditLog` does. A last line that is cut off is left out. */
  async read(): Promise<AuditEntry[]> {
    const text = await readFile(this.path, 'utf8').catch((error) => {
      if (error?.code === 'ENOENT') return ''
      throw error
    })
    const lines = text.split('\n')
    return lines.flatMap((line, i) => {
      try {
        return line.trim() ? [JSON.parse(line) as AuditEntry] : []
      } catch {
        if (i === lines.length - 1) return []
        throw new Error(`line ${i + 1} of the audit log is not valid JSON`)
      }
    })
  }
}

/** Keeps entries in memory. For tests and short scripts. */
export class MemoryAuditLog implements AuditSink {
  readonly entries: AuditEntry[] = []
  async append(record: AuditRecord) {
    const prev = this.entries.at(-1)?.hash ?? GENESIS
    const body = { ...record, seq: this.entries.length + 1, prev }
    const entry = { ...body, hash: sha256(canonical(body)) }
    this.entries.push(entry)
    return entry
  }
}

export type VerifyResult = { ok: true; entries: number; head: string } | { ok: false; entries: number; brokenAt: number; reason: string }

/** Whether every entry is intact, there only once, and follows from an earlier one, if not from the one before it. */
function isForked(entries: AuditEntry[]): boolean {
  const seqs = new Map([[GENESIS, 0]])
  return entries.every(({ hash, ...body }) => {
    const follows = !seqs.has(hash) && body.seq === seqs.get(body.prev)! + 1 && sha256(canonical(body)) === hash
    seqs.set(hash, body.seq)
    return follows
  })
}
const FORKED = '. But every entry is intact and follows from an earlier one, as when several servers write to one log with txfence 0.1.3 or older'

/** Recompute every hash and link. */
export function verifyAuditEntries(entries: AuditEntry[]): VerifyResult {
  let prev = GENESIS
  for (let i = 0; i < entries.length; i++) {
    const { hash, ...body } = entries[i]
    if (body.seq !== i + 1) return { ok: false, entries: entries.length, brokenAt: i + 1, reason: `expected seq ${i + 1}, found ${body.seq}${isForked(entries) ? FORKED : ''}` }
    if (body.prev !== prev) return { ok: false, entries: entries.length, brokenAt: i + 1, reason: 'previous-hash link does not match' }
    if (sha256(canonical(body)) !== hash) return { ok: false, entries: entries.length, brokenAt: i + 1, reason: 'entry was modified' }
    prev = hash
  }
  return { ok: true, entries: entries.length, head: prev }
}

export async function verifyAuditLog(path: string): Promise<VerifyResult> {
  const lines = (await readFile(path, 'utf8')).trim().split('\n').filter(Boolean)
  const entries: AuditEntry[] = []
  for (let i = 0; i < lines.length; i++) {
    try {
      entries.push(JSON.parse(lines[i]))
    } catch {
      return { ok: false, entries: lines.length, brokenAt: i + 1, reason: 'line is not valid JSON' }
    }
  }
  return verifyAuditEntries(entries)
}
