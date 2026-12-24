import { appendFile, mkdir, readFile } from 'node:fs/promises'
import { dirname } from 'node:path'
import { createHash } from 'node:crypto'
import type { SimulatedApproval } from './evaluate.js'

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
  /** Balance changes (`id` for an NFT or ERC-1155 token) and approvals that the simulation saw, tokens it could not read leaving, and why it may not show all native coin that left. */
  simulation?: { ran: boolean; reverted?: boolean; changes?: { token: string; id?: bigint; diff: bigint }[]; approvals?: SimulatedApproval[]; unreadable?: string[]; nativeUnverified?: string; error?: string }
}

export interface AuditEntry extends AuditRecord {
  seq: number
  prev: string
  hash: string
}

export interface AuditSink {
  append(record: AuditRecord): Promise<AuditEntry>
  /** Every record whose `append` is done, also by other servers, with all its fields, oldest first. Amounts can be decimal strings. With it, the MCP server knows payments from before a restart. */
  read?(): Promise<AuditRecord[]>
}

/**
 * Append-only JSONL file where each line carries the hash of the previous one.
 * Editing, reordering or deleting a line breaks the chain, and `verifyAuditLog` reports where.
 * Anchor the latest hash somewhere you control (a commit, a chat message, a chain) to also detect truncation.
 */
export class FileAuditLog implements AuditSink {
  private tail: Promise<{ seq: number; hash: string }> | null = null
  private queue: Promise<unknown> = Promise.resolve()
  constructor(private readonly path: string) {}

  private async readTail() {
    try {
      const lines = (await readFile(this.path, 'utf8')).trim().split('\n').filter(Boolean)
      if (!lines.length) return { seq: 0, hash: GENESIS }
      const last = JSON.parse(lines[lines.length - 1]) as AuditEntry
      return { seq: last.seq, hash: last.hash }
    } catch (error: any) {
      if (error?.code === 'ENOENT') return { seq: 0, hash: GENESIS }
      throw error
    }
  }

  append(record: AuditRecord): Promise<AuditEntry> {
    const next = this.queue.then(async () => {
      this.tail ??= this.readTail()
      const { seq, hash: prev } = await this.tail
      const body = { ...record, seq: seq + 1, prev }
      const hash = sha256(canonical(body))
      const entry: AuditEntry = { ...body, hash }
      await mkdir(dirname(this.path), { recursive: true })
      await appendFile(this.path, canonical(entry) + '\n')
      this.tail = Promise.resolve({ seq: entry.seq, hash })
      return entry
    })
    this.queue = next.catch(() => {})
    return next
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

/** Recompute every hash and link. */
export function verifyAuditEntries(entries: AuditEntry[]): VerifyResult {
  let prev = GENESIS
  for (let i = 0; i < entries.length; i++) {
    const { hash, ...body } = entries[i]
    if (body.seq !== i + 1) return { ok: false, entries: entries.length, brokenAt: i + 1, reason: `expected seq ${i + 1}, found ${body.seq}` }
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
