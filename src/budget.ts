import { mkdir, readFile, rename, rmdir, writeFile } from 'node:fs/promises'
import { dirname } from 'node:path'
import { randomUUID } from 'node:crypto'

/** One counter to charge, with the rolling windows it must stay under. */
export interface Charge {
  key: string
  amount: bigint
  windows: { seconds: number; max: bigint }[]
  /** Longest window this charge will ever be counted in. Stores must remember it at least this long. */
  keepSeconds?: number
}

export type ReserveResult =
  | { ok: true; id: string }
  | { ok: false; key: string; seconds: number; max: bigint; used: bigint; amount: bigint }

/**
 * Rolling-window budgets. `reserve` must check every window and record every charge atomically,
 * so parallel agents sharing a store cannot both slip under a limit.
 * Policies that share a budget should use the same windows: an entry is kept for the windows of the policy that wrote it.
 */
export interface BudgetStore {
  /** Totals used inside a window ending now, per key. Read-only. */
  used(key: string, seconds: number, nowMs: number): Promise<bigint>
  reserve(charges: Charge[], nowMs: number): Promise<ReserveResult>
  /** Undo a reservation, e.g. when signing failed. */
  release(id: string): Promise<void>
}

interface Entry {
  id: string
  t: number
  amount: bigint
  keepMs?: number
}

const entry = (id: string, t: number, c: Charge): Entry => ({ id, t, amount: c.amount, keepMs: (c.keepSeconds ?? 0) * 1000 })

function check(state: Map<string, Entry[]>, charges: Charge[], nowMs: number): ReserveResult | null {
  for (const c of charges) {
    if (typeof c.amount !== 'bigint' || c.amount < 0n) throw new RangeError(`txfence: charge on ${c.key} is negative or not a bigint`)
    const entries = state.get(c.key) ?? []
    for (const w of c.windows) {
      const since = nowMs - w.seconds * 1000
      const used = entries.filter((e) => e.t > since).reduce((s, e) => s + e.amount, 0n)
      if (used + c.amount > w.max) return { ok: false, key: c.key, seconds: w.seconds, max: w.max, used, amount: c.amount }
    }
  }
  return null
}

function prune(state: Map<string, Entry[]>, nowMs: number, keepMs: number) {
  for (const [key, entries] of state) {
    const kept = entries.filter((e) => e.t > nowMs - Math.max(keepMs, e.keepMs ?? 0))
    if (kept.length) state.set(key, kept)
    else state.delete(key)
  }
}

/** In-process store. Good for one agent process and for tests. */
export class MemoryBudgetStore implements BudgetStore {
  private state = new Map<string, Entry[]>()
  private queue: Promise<unknown> = Promise.resolve()
  constructor(private readonly keepMs = 31 * 86_400_000) {}

  private serial<T>(fn: () => T | Promise<T>): Promise<T> {
    const next = this.queue.then(fn, fn)
    this.queue = next.catch(() => {})
    return next
  }

  async used(key: string, seconds: number, nowMs: number) {
    const since = nowMs - seconds * 1000
    return (this.state.get(key) ?? []).filter((e) => e.t > since).reduce((s, e) => s + e.amount, 0n)
  }

  reserve(charges: Charge[], nowMs: number) {
    return this.serial((): ReserveResult => {
      prune(this.state, nowMs, this.keepMs)
      const failed = check(this.state, charges, nowMs)
      if (failed) return failed
      const id = randomUUID()
      for (const c of charges) this.state.set(c.key, [...(this.state.get(c.key) ?? []), entry(id, nowMs, c)])
      return { ok: true, id }
    })
  }

  release(id: string) {
    return this.serial(() => {
      for (const [key, entries] of this.state) this.state.set(key, entries.filter((e) => e.id !== id))
    })
  }
}

/**
 * JSON file store shared by several processes on one machine.
 * Uses a lock directory (atomic mkdir) and an atomic rename on write.
 * For agents on different machines, implement BudgetStore on Redis or Postgres.
 */
export class FileBudgetStore implements BudgetStore {
  constructor(
    private readonly path: string,
    private readonly opts: { keepMs?: number; lockTimeoutMs?: number } = {},
  ) {}

  private async load(): Promise<Map<string, Entry[]>> {
    try {
      const raw = JSON.parse(await readFile(this.path, 'utf8')) as Record<string, { id: string; t: number; amount: string }[]>
      return new Map(Object.entries(raw).map(([k, v]) => [k, v.map((e) => ({ ...e, amount: BigInt(e.amount) }))]))
    } catch (error: any) {
      if (error?.code === 'ENOENT') return new Map()
      throw error
    }
  }

  private async save(state: Map<string, Entry[]>) {
    const obj = Object.fromEntries([...state].map(([k, v]) => [k, v.map((e) => ({ ...e, amount: e.amount.toString() }))]))
    const tmp = `${this.path}.${process.pid}.${randomUUID()}.tmp`
    await writeFile(tmp, JSON.stringify(obj))
    await rename(tmp, this.path)
  }

  private async locked<T>(fn: () => Promise<T>): Promise<T> {
    await mkdir(dirname(this.path), { recursive: true })
    const lock = `${this.path}.lock`
    const deadline = Date.now() + (this.opts.lockTimeoutMs ?? 5000)
    for (;;) {
      try {
        await mkdir(lock)
        break
      } catch (error: any) {
        if (error?.code !== 'EEXIST') throw error
        if (Date.now() > deadline) throw new Error(`txfence: budget store is locked (${lock}). Remove it if no agent is running.`)
        await new Promise((r) => setTimeout(r, 15 + Math.random() * 30))
      }
    }
    try {
      return await fn()
    } finally {
      await rmdir(lock).catch(() => {})
    }
  }

  async used(key: string, seconds: number, nowMs: number) {
    const state = await this.load()
    const since = nowMs - seconds * 1000
    return (state.get(key) ?? []).filter((e) => e.t > since).reduce((s, e) => s + e.amount, 0n)
  }

  reserve(charges: Charge[], nowMs: number) {
    return this.locked(async (): Promise<ReserveResult> => {
      const state = await this.load()
      prune(state, nowMs, this.opts.keepMs ?? 31 * 86_400_000)
      const failed = check(state, charges, nowMs)
      if (failed) return failed
      const id = randomUUID()
      for (const c of charges) state.set(c.key, [...(state.get(c.key) ?? []), entry(id, nowMs, c)])
      await this.save(state)
      return { ok: true, id }
    })
  }

  release(id: string) {
    return this.locked(async () => {
      const state = await this.load()
      for (const [key, entries] of state) state.set(key, entries.filter((e) => e.id !== id))
      await this.save(state)
    })
  }
}
