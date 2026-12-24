import { afterAll, afterEach, describe, expect, it, vi } from 'vitest'
import { spawn, spawnSync, type ChildProcess } from 'node:child_process'
import { createHash } from 'node:crypto'
import { once } from 'node:events'
import fs, { chmodSync, readdirSync } from 'node:fs'
import { appendFile, chmod, mkdir, mkdtemp, open, readdir, readFile, rm, truncate, writeFile } from 'node:fs/promises'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { Client } from '@modelcontextprotocol/sdk/client/index.js'
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js'
import { privateKeyToAccount } from 'viem/accounts'
import { canonical } from '../src/audit.js'
import { createFence, FileAuditLog, MemoryAuditLog, MemoryBudgetStore, verifyAuditLog, type AuditEntry, type AuditRecord } from '../src/index.js'

const SRC = join(import.meta.dirname, '../src')
const TMP = await mkdtemp(join(tmpdir(), 'txfence-audit-'))
const running: ChildProcess[] = []
afterEach(() => {
  vi.restoreAllMocks()
  syncBuiltinESMExports()
  for (const child of running.splice(0)) child.kill('SIGKILL')
})
afterAll(() => rm(TMP, { recursive: true, force: true }))

const newPath = async () => join(await mkdtemp(join(TMP, 'state-')), 'audit.jsonl')
const record = (result: string, intents: unknown[] = []) => ({ at: 'now', method: 'signMessage', account: '0x', intents, verdict: 'allow', findings: [], outcome: 'signed', result }) as AuditRecord
const lines = async (path: string) => (await readFile(path, 'utf8')).split('\n').filter(Boolean)
const results = async (path: string) => (await lines(path)).map((line) => (JSON.parse(line) as AuditEntry).result)
const filesNextTo = (path: string) => readdir(dirname(path))
/** What all open files have in common, to spy on their methods. */
async function fileHandles(path: string) {
  const file = await open(path)
  await file.close()
  return Object.getPrototypeOf(file)
}
/** Changes an entry, and gives it the hash that it needs then. */
function forge(line: string, change: Partial<AuditEntry>) {
  const { hash, ...body } = { ...JSON.parse(line), ...change }
  return canonical({ ...body, hash: createHash('sha256').update(canonical(body)).digest('hex') })
}

/** Another server with this log, in a process of its own. It runs `code`. */
function server(path: string, code: string) {
  const script = `
    import { writeSync } from 'node:fs'
    import { once } from 'node:events'
    import { FileAuditLog } from ${JSON.stringify(pathToFileURL(join(SRC, 'audit.ts')))}
    const log = new FileAuditLog(${JSON.stringify(path)}), record = ${record}
    /** Something to write that does this while it is written. */
    const during = (does) => record('during', [{ toJSON: does }])
    ${code}`
  const child = spawn(process.execPath, ['--import', 'tsx', '--input-type=module', '--eval', script], { stdio: ['pipe', 'pipe', 'inherit'] })
  running.push(child)
  return child
}

/** A server that has begun to write and does not get on, for example because it is suspended. */
async function stuckServer(path: string) {
  const child = server(path, `await log.append(during(() => { writeSync(1, 'stuck'); Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0) }))`)
  await once(child.stdout!, 'data')
  return { end: () => { child.kill('SIGKILL'); return once(child, 'exit') } }
}

describe('several servers with one audit log', () => {
  it('stay one chain if they take turns', async () => {
    const path = await newPath()
    const [a, b] = [new FileAuditLog(path), new FileAuditLog(path)]
    for (const [log, result] of [[a, 'a1'], [b, 'b1'], [a, 'a2'], [a, 'a3'], [b, 'b2']] as const) await log.append(record(result))
    expect(await results(path)).toEqual(['a1', 'b1', 'a2', 'a3', 'b2'])
    expect(await verifyAuditLog(path)).toMatchObject({ ok: true, entries: 5 })
    expect(await filesNextTo(path)).toEqual(['audit.jsonl'])
  })

  it('stay one chain if they write at the same time, each in its own order', async () => {
    const path = await newPath()
    const names = ['a', 'b', 'c'], counts = Array.from({ length: 30 }, (_, i) => i)
    await Promise.all(names.flatMap((name) => {
      const log = new FileAuditLog(path)
      return counts.map((i) => log.append(record(`${name}${i}`)))
    }))
    expect(await verifyAuditLog(path)).toMatchObject({ ok: true, entries: 90 })
    const all = await results(path)
    for (const name of names) expect(all.filter((r) => r!.startsWith(name))).toEqual(counts.map((i) => `${name}${i}`))
    expect(await filesNextTo(path)).toEqual(['audit.jsonl'])
  })

  it('stay one chain if they are processes that write at the same time', async () => {
    const path = await newPath()
    const names = ['a', 'b', 'c'], counts = Array.from({ length: 60 }, (_, i) => i)
    const servers = names.map((name) => server(path, `
      writeSync(1, 'ready')
      await once(process.stdin, 'data')
      for (let i = 0; i < ${counts.length}; i++) {
        await new Promise((r) => setTimeout(r, Math.random() * 3)) // otherwise one of them can write all of its entries in one go
        await log.append(record('${name}' + i))
      }
      process.exit()`))
    await Promise.all(servers.map((s) => once(s.stdout!, 'data')))
    const ends = servers.map((s) => once(s, 'exit'))
    for (const s of servers) s.stdin!.write('go')
    expect((await Promise.all(ends)).map(([code]) => code)).toEqual([0, 0, 0])
    expect(await verifyAuditLog(path)).toMatchObject({ ok: true, entries: 180 })
    const all = await results(path)
    for (const name of names) expect(all.filter((r) => r!.startsWith(name))).toEqual(counts.map((i) => `${name}${i}`))
    // They did write at the same time, not one after the other.
    expect(all.join().match(/a\d+,[bc]|b\d+,[ac]|c\d+,[ab]/g)!.length).toBeGreaterThan(5)
  }, 20_000)

  it.each([
    ['is killed', `process.kill(process.pid, 'SIGKILL')`],
    ['exits', 'process.exit()'],
  ])('go on if one of them %s in the middle of a write', async (_, dies) => {
    const path = await newPath()
    const log = new FileAuditLog(path)
    await log.append(record('mine'))
    await once(server(path, `await log.append(record('theirs')); await log.append(during(() => ${dies}))`), 'exit')
    await log.append(record('mine again'))
    expect(await results(path)).toEqual(['mine', 'theirs', 'mine again'])
    expect(await verifyAuditLog(path)).toMatchObject({ ok: true, entries: 3 })
    expect(await filesNextTo(path)).toEqual(['audit.jsonl'])
  })

  it('go on if one of them is killed at any other moment, with all that it had written', async () => {
    await Promise.all(Array.from({ length: 8 }, async () => {
      const path = await newPath()
      const child = server(path, `for (;;) { await log.append(record('theirs')); writeSync(1, '.') }`)
      let done = 0
      child.stdout!.on('data', (dots) => { done += dots.length })
      await once(child.stdout!, 'data')
      await new Promise((r) => setTimeout(r, Math.random() * 50))
      child.kill('SIGKILL')
      await once(child, 'close')
      const theirs = await results(path)
      expect(theirs.length - done).toBeOneOf([0, 1]) // the last one can be written, but not yet reported
      await new FileAuditLog(path).append(record('mine'))
      expect(await results(path)).toEqual([...theirs, 'mine'])
      expect(await verifyAuditLog(path)).toMatchObject({ ok: true })
      expect(await filesNextTo(path)).toEqual(['audit.jsonl'])
    }))
  }, 20_000)

  it('work with two MCP servers from the command line that have the same --state', async () => {
    const state = dirname(await newPath()), policy = join(state, 'policy.json')
    await writeFile(policy, JSON.stringify({ version: 1, chains: ['eip155:196'], messages: { personal: 'allow' } }))
    const cli = (...args: string[]) => ['--import', 'tsx', join(SRC, 'cli.ts'), ...args, '--state', state]
    const clients = await Promise.all(['claude', 'cursor'].map(async (name) => {
      const client = new Client({ name, version: '1.0.0' })
      const env = { ...process.env, TXFENCE_PRIVATE_KEY: `0x${'11'.repeat(32)}` } as Record<string, string>
      await client.connect(new StdioClientTransport({ command: process.execPath, args: cli('--policy', policy, '--scope', name), env, stderr: 'ignore' }))
      return client
    }))
    for (let i = 0; i < 5; i++) await Promise.all(clients.map((client) => client.callTool({ name: 'sign_message', arguments: { message: `gm ${i}` } })))
    await Promise.all(clients.map((client) => client.close()))
    expect(spawnSync(process.execPath, cli('verify-audit'), { encoding: 'utf8' }).stdout).toMatch(/^ok: 10 entries/)
  }, 30_000)
})

describe('an audit log that another server keeps busy', () => {
  it('refuses to add an entry, and takes it when that server is gone', async () => {
    const path = await newPath()
    const log = new FileAuditLog(path, { lockTimeoutMs: 300 })
    await log.append(record('1'))
    const other = await stuckServer(path)
    const before = await readFile(path)
    await expect(log.append(record('2'))).rejects.toThrow(`txfence: audit log is locked by another server (${path}.lock). The owner should stop that server if it hangs, or remove the lock if there is none.`)
    expect(await readFile(path)).toEqual(before)
    await other.end()
    await log.append(record('3'))
    expect(await results(path)).toEqual(['1', '3'])
    expect(await verifyAuditLog(path)).toMatchObject({ ok: true, entries: 2 })
  })

  it('waits for 5 s if nothing else is set', async () => {
    const path = await newPath(), { now } = performance, settled = vi.fn()
    let later = 0
    vi.spyOn(performance, 'now').mockImplementation(() => now.call(performance) + later)
    await mkdir(`${path}.lock`)
    await writeFile(join(`${path}.lock`, '1-0123456789abcdef-x'), '')
    const answer = expect(new FileAuditLog(path).append(record('1')).finally(settled)).rejects.toThrow('audit log is locked')
    await new Promise((r) => setTimeout(r, 50))
    later = 4_000
    await new Promise((r) => setTimeout(r, 50))
    expect(settled).not.toHaveBeenCalled()
    later = 5_000
    await answer
  }, 3_000)

  it('waits longer for servers that are busy, but get on', async () => {
    const path = await newPath(), file = (i: number) => join(`${path}.lock`, `1-0123456789abcdef-${i}`)
    await mkdir(`${path}.lock`)
    await writeFile(file(0), '')
    const answer = new FileAuditLog(path, { lockTimeoutMs: 600 }).append(record('1'))
    for (let i = 1; i <= 6; i++) {
      await new Promise((r) => setTimeout(r, 150))
      await writeFile(file(i), '') // before the last one is out, so it is never free
      await rm(file(i - 1))
    }
    await rm(`${path}.lock`, { recursive: true })
    expect(await answer).toMatchObject({ seq: 1 })
  })

  it('shows the others that it gets on: it has the lock under another name for each entry', async () => {
    const path = await newPath(), log = new FileAuditLog(path), names = new Set<string>()
    const entry = record('1', [{ toJSON: () => { for (const name of readdirSync(`${path}.lock`)) names.add(name) } }])
    await log.append(entry)
    await log.append(entry)
    expect(names.size).toBe(2)
  })

  it('does not let entries wait one after the other for a server that does not get on', async () => {
    const path = await newPath()
    const other = await stuckServer(path)
    const log = new FileAuditLog(path, { lockTimeoutMs: 400 })
    const start = Date.now()
    const answers = await Promise.allSettled(Array.from({ length: 10 }, (_, i) => log.append(record(`${i}`))))
    expect(answers.map((a) => a.status)).toEqual(Array(10).fill('rejected'))
    expect(Date.now() - start).toBeGreaterThanOrEqual(400)
    expect(Date.now() - start).toBeLessThan(2_000) // and not 4 s
    await other.end()
  })

  it('does not take the files that the system adds to the lock for another server', async () => {
    const path = await newPath()
    await mkdir(`${path}.lock`)
    for (const name of ['.DS_Store', '._1-0123456789abcdef-x', 'Thumbs.db']) await writeFile(join(`${path}.lock`, name), '') // on a USB stick, macOS adds one like the second to every file
    const [a, b] = [new FileAuditLog(path, { lockTimeoutMs: 100 }), new FileAuditLog(path, { lockTimeoutMs: 100 })]
    for (const [log, result] of [[a, '1'], [b, '2'], [a, '3']] as const) await log.append(record(result))
    expect(await verifyAuditLog(path)).toMatchObject({ ok: true, entries: 3 })
  })

  it('does not take the lock from a process that it cannot look up, because it runs in another container', async () => {
    const path = await newPath()
    await mkdir(`${path}.lock`)
    await writeFile(join(`${path}.lock`, '999999999-0123456789abcdef-x'), '')
    await expect(new FileAuditLog(path, { lockTimeoutMs: 100 }).append(record('1'))).rejects.toThrow('audit log is locked')
    await rm(`${path}.lock`, { recursive: true }) // as the message says
    await new FileAuditLog(path).append(record('2'))
    expect(await results(path)).toEqual(['2'])
  })

  it('does not take the lock from a process of another user', async () => {
    const path = await newPath(), names: string[] = []
    await new FileAuditLog(path).append(record('1', [{ toJSON: () => { names.push(...readdirSync(`${path}.lock`)) } }]))
    await mkdir(`${path}.lock`)
    await writeFile(join(`${path}.lock`, names[0].replace(/^\d+/, '1')), '') // process 1 always runs, and belongs to root
    await expect(new FileAuditLog(path, { lockTimeoutMs: 100 }).append(record('2'))).rejects.toThrow('audit log is locked')
  })

  it('gives up too if that server is gone, but nobody can remove its file from the lock', async () => {
    const path = await newPath()
    await once(server(path, `await log.append(during(() => process.kill(process.pid, 'SIGKILL')))`), 'exit')
    const file = join(`${path}.lock`, (await readdir(`${path}.lock`))[0])
    await rm(file)
    await mkdir(file) // `unlink` fails now, as for a file of another user
    await expect(new FileAuditLog(path, { lockTimeoutMs: 100 }).append(record('1'))).rejects.toThrow('audit log is locked')
  }, 3_000)
})

describe('an audit log', () => {
  it('makes the folder that it is in', async () => {
    const path = join(dirname(await newPath()), 'new/state/audit.jsonl')
    await new FileAuditLog(path).append(record('1'))
    expect(await results(path)).toEqual(['1'])
  })

  it('has a refusal even if the caller did not wait for it', async () => {
    const audit = new FileAuditLog(await newPath()), store = new MemoryBudgetStore(), caller = { signal: AbortSignal.abort() } as any
    const [friend, stranger] = [`0x${'1'.repeat(40)}`, `0x${'6'.repeat(40)}`] as const
    const { account } = createFence(privateKeyToAccount(`0x${'11'.repeat(32)}`), { policy: { version: 1, chains: ['eip155:196'], assets: [{ id: 'okb', chain: 'eip155:196' }], recipients: [{ address: friend }] }, store, audit })
    const payment = { chainId: 196, type: 'eip1559' as const, nonce: 0, gas: 21_000n, maxFeePerGas: 1n, maxPriorityFeePerGas: 1n, value: 5n }
    await expect(account.signTransaction({ ...payment, to: stranger }, caller)).rejects.toThrow('is not in the policy')
    vi.spyOn(store, 'reserve').mockResolvedValueOnce({ ok: false, key: 'okb', seconds: 60, max: 9n, used: 9n, amount: 5n })
    await expect(account.signTransaction({ ...payment, to: friend }, caller)).rejects.toThrow('changed while deciding')
    expect((await audit.read()).map((entry) => entry.outcome)).toEqual(['denied', 'denied'])
  })

  it('does not count how long ago the last problem with the lock was', async () => {
    const path = await newPath(), log = new FileAuditLog(path, { lockTimeoutMs: 100 })
    for (const result of ['1', '2']) {
      vi.spyOn(fs.promises, 'mkdir').mockRejectedValueOnce(Object.assign(new Error('ENOENT: no such file or directory'), { code: 'ENOENT' })) // as when somebody is just removing it
      syncBuiltinESMExports()
      await log.append(record(result))
      await new Promise((r) => setTimeout(r, 150))
    }
    expect(await results(path)).toEqual(['1', '2'])
  })

  it('goes on if a server could not leave the lock once', async () => {
    const path = await newPath(), log = new FileAuditLog(path, { lockTimeoutMs: 100 })
    await log.append(record('1', [{ toJSON: () => chmodSync(`${path}.lock`, 0o500) }])) // now nobody can remove a file from it
    await chmod(`${path}.lock`, 0o700)
    await log.append(record('2'))
    await new FileAuditLog(path, { lockTimeoutMs: 100 }).append(record('3'))
    expect(await verifyAuditLog(path)).toMatchObject({ ok: true, entries: 3 })
    expect(await filesNextTo(path)).toEqual(['audit.jsonl'])
  })

  it('is free for the others if a server cannot see who else is in the lock', async () => {
    const path = await newPath()
    vi.spyOn(fs.promises, 'readdir').mockResolvedValueOnce([]).mockRejectedValue(Object.assign(new Error('EMFILE: too many open files'), { code: 'EMFILE' }))
    syncBuiltinESMExports()
    await expect(new FileAuditLog(path, { lockTimeoutMs: 100 }).append(record('1'))).rejects.toThrow('too many open files')
    vi.restoreAllMocks()
    syncBuiltinESMExports()
    await new FileAuditLog(path, { lockTimeoutMs: 100 }).append(record('2'))
    expect(await results(path)).toEqual(['2'])
  })
})

describe('a payment that cannot be written to the audit log', () => {
  const signer = privateKeyToAccount(`0x${'11'.repeat(32)}`)
  const TO = '0x1111111111111111111111111111111111111111', TOKEN = '0x2222222222222222222222222222222222222222', STRANGER = '0x6666666666666666666666666666666666666666'
  const policy = {
    version: 1 as const,
    chains: ['eip155:196'],
    assets: [{ id: 'okb', chain: 'eip155:196' }, { id: 'usd', chain: 'eip155:196', address: TOKEN }],
    recipients: [{ address: TO }],
    rateLimits: [{ seconds: 3600, maxTx: 9 }],
    messages: { personal: 'allow' as const },
  }
  const transaction = { chainId: 196, type: 'eip1559' as const, nonce: 0, gas: 21_000n, maxFeePerGas: 1n, maxPriorityFeePerGas: 1n, to: TO as `0x${string}`, value: 5n }
  const x402 = {
    domain: { name: 'usd', version: '1', chainId: 196, verifyingContract: TOKEN as `0x${string}` },
    types: { TransferWithAuthorization: [['from', 'address'], ['to', 'address'], ['value', 'uint256'], ['validAfter', 'uint256'], ['validBefore', 'uint256'], ['nonce', 'bytes32']].map(([name, type]) => ({ name, type })) },
    primaryType: 'TransferWithAuthorization' as const,
    message: { from: signer.address, to: TO, value: 7n, validAfter: 0n, validBefore: 9_999_999_999n, nonce: `0x${'00'.repeat(32)}` },
  }
  type Account = ReturnType<typeof createFence>['account']

  it.each<[string, (account: Account) => Promise<string>]>([
    ['a transaction', (account) => account.signTransaction(transaction)],
    ['an x402 payment', (account) => account.signTypedData(x402 as any)],
    ['a message', (account) => account.signMessage({ message: 'gm' })],
  ])('gives nobody the signature, and gives the budget back: %s', async (_, sign) => {
    const path = await newPath(), store = new MemoryBudgetStore()
    const used = () => Promise.all(['asset:okb', 'asset:usd', 'tx'].map((key) => store.used(`default:${key}`, 3600, Date.now())))
    const { account } = createFence(signer, { policy, store, audit: new FileAuditLog(path, { lockTimeoutMs: 300 }) })
    const other = await stuckServer(path)
    await expect(sign(account)).rejects.toThrow('audit log is locked')
    expect(await used()).toEqual([0n, 0n, 0n])
    expect(await lines(path)).toEqual([])
    await other.end()
    expect(await sign(account)).toMatch(/^0x/)
    expect((await new FileAuditLog(path).read()).map((entry) => entry.outcome)).toEqual(['signed'])
    expect(await verifyAuditLog(path)).toMatchObject({ ok: true, entries: 1 })
  })

  it('is dropped if the caller gives up while the log is locked, and gives the budget back', async () => {
    const path = await newPath(), store = new MemoryBudgetStore(), audit = new FileAuditLog(path), caller = new AbortController()
    const append = vi.spyOn(audit, 'append')
    const { account } = createFence(signer, { policy, store, audit })
    const other = await stuckServer(path)
    const answer = account.signTransaction(transaction, { signal: caller.signal } as any)
    await expect.poll(() => append.mock.calls.length).toBe(1) // it is signed, and waits for the log
    caller.abort()
    await other.end()
    await expect(answer).rejects.toThrow('the caller stopped waiting, so the signature was dropped')
    expect(await store.used('default:tx', 3600, Date.now())).toBe(0n)
    expect((await audit.read()).map(({ outcome, result }) => [outcome, result])).toEqual([['error', undefined]])
  })

  it('says in the log that it was not sent, if only the first try to write failed', async () => {
    const log = new MemoryAuditLog(), store = new MemoryBudgetStore()
    vi.spyOn(log, 'append').mockRejectedValueOnce(new Error('txfence: audit log is locked'))
    const { account } = createFence(signer, { policy, store, audit: log })
    await expect(account.signTransaction(transaction)).rejects.toThrow('audit log is locked')
    expect(log.entries).toMatchObject([{ outcome: 'error', error: 'txfence: audit log is locked' }])
    expect(await store.used('default:tx', 3600, Date.now())).toBe(0n)
  })

  it('signs nothing if a refusal cannot be written either', async () => {
    const path = await newPath(), sign = vi.fn(signer.signTransaction)
    const { account } = createFence({ ...signer, signTransaction: sign as typeof signer.signTransaction }, { policy, audit: new FileAuditLog(path, { lockTimeoutMs: 300 }) })
    const other = await stuckServer(path)
    await expect(account.signTransaction({ ...transaction, to: STRANGER })).rejects.toThrow('audit log is locked')
    await other.end()
    await expect(account.signTransaction({ ...transaction, to: STRANGER })).rejects.toThrow('is not in the policy')
    expect(sign).not.toHaveBeenCalled()
  })
})

describe('adding to an audit log', () => {
  const filled = async (count: number) => {
    const path = await newPath(), log = new FileAuditLog(path)
    for (let i = 1; i <= count; i++) await log.append(record(`${i}`))
    return { path, log }
  }

  it('does not read all of a long log', async () => {
    const { path } = await filled(1)
    const entry = await readFile(path, 'utf8')
    await truncate(path, 3 * 2 ** 30) // 3 GB that take no space on the disk, and are too much for `readFile`
    await appendFile(path, `\n${entry}`)
    expect(await new FileAuditLog(path).append(record('2'))).toMatchObject({ seq: 2, prev: JSON.parse(entry).hash })
  })

  it.skipIf(process.platform === 'win32')('closes the file each time', async () => {
    const { log } = await filled(1), openFiles = () => readdirSync('/dev/fd').length
    const before = openFiles()
    for (let i = 0; i < 20; i++) await log.append(record('2'))
    expect(openFiles()).toBeLessThan(before + 10)
  })

  it('finds the last entry, however long it is', async () => {
    const { path } = await filled(1)
    for (const length of [1_000, 21_800, 21_900, 100_000, 400_000]) await new FileAuditLog(path).append(record('付'.repeat(length)))
    await new FileAuditLog(path).append(record('end'))
    expect(await verifyAuditLog(path)).toMatchObject({ ok: true, entries: 7 })
  })

  it('starts a new line if the last one has no end', async () => {
    const { path } = await filled(2)
    await truncate(path, (await readFile(path)).length - 1)
    const [a, b] = [new FileAuditLog(path), new FileAuditLog(path)]
    for (const [log, result] of [[a, '3'], [b, '4'], [a, '5']] as const) await log.append(record(result))
    expect(await results(path)).toEqual(['1', '2', '3', '4', '5'])
    expect(await verifyAuditLog(path)).toMatchObject({ ok: true, entries: 5 })
  })

  it.each([
    ['is cut off', (text: string) => text.slice(0, -30)],
    ['is not an entry', (text: string) => `${text}{}\n`],
  ])('waits for the owner if the last line %s', async (_, damage) => {
    const { path, log } = await filled(2)
    const good = await readFile(path, 'utf8')
    await writeFile(path, damage(good))
    const fresh = new FileAuditLog(path)
    for (const server of [fresh, log]) await expect(server.append(record('3'))).rejects.toThrow('last line of the audit log')
    expect(await readFile(path, 'utf8')).toBe(damage(good))
    await writeFile(path, good)
    await fresh.append(record('3'))
    await log.append(record('4'))
    expect(await verifyAuditLog(path)).toMatchObject({ ok: true, entries: 4 })
  })

  it('writes an entry in one go, however long it is, because a kill in between would leave half of it', async () => {
    const { path, log } = await filled(1)
    const write = vi.spyOn(await fileHandles(path), 'write')
    await log.append(record('x'.repeat(3_000_000)))
    expect(write).toHaveBeenCalledOnce()
    expect(await verifyAuditLog(path)).toMatchObject({ ok: true, entries: 2 })
  })

  it('writes the rest if the system takes only a part of an entry', async () => {
    const { path, log } = await filled(2)
    const handles = await fileHandles(path), { write } = handles
    vi.spyOn(handles, 'write').mockImplementationOnce(function (this: any, data: any) { return write.call(this, data, 0, 50) })
    await log.append(record('3'))
    expect(await results(path)).toEqual(['1', '2', '3'])
    expect(await verifyAuditLog(path)).toMatchObject({ ok: true, entries: 3 })
  })

  it('takes back what it wrote of an entry if the disk is full', async () => {
    const { path, log } = await filled(2)
    const before = await readFile(path), handles = await fileHandles(path), { write } = handles
    vi.spyOn(handles, 'write')
      .mockImplementationOnce(function (this: any, data: any) { return write.call(this, data, 0, 50) })
      .mockRejectedValueOnce(Object.assign(new Error('ENOSPC: no space left on device, write'), { code: 'ENOSPC' }))
    await expect(log.append(record('3'))).rejects.toThrow('no space left')
    expect(await readFile(path)).toEqual(before)
    await log.append(record('4'))
    expect(await results(path)).toEqual(['1', '2', '4'])
    expect(await verifyAuditLog(path)).toMatchObject({ ok: true, entries: 3 })
  })
})

describe('what a running server knows of its own entries', () => {
  it.each<[string, (all: string[]) => string[]]>([
    ['removed', (all) => all.slice(0, -1)],
    ['forged, with the right hash', (all) => all.with(-1, forge(all.at(-1)!, { result: 'forged' }))],
    ['removed, with all others', () => []],
  ])('shows that the last one was %s', async (_, change) => {
    for (const others of [false, true]) {
      const path = await newPath(), log = new FileAuditLog(path)
      for (const result of ['1', '2', '3']) await log.append(record(result))
      await writeFile(path, change(await lines(path)).map((line) => `${line}\n`).join(''))
      if (others) await new FileAuditLog(path).append(record('of another server'))
      expect(await verifyAuditLog(path)).toMatchObject({ ok: true }) // nobody can see it yet
      await log.append(record('4'))
      expect(await verifyAuditLog(path)).toMatchObject({ ok: false })
      expect((await results(path)).at(-1)).toBe('4')
    }
  })
})

describe('a log that older versions broke, because several servers wrote to it', () => {
  /** Two servers that read the log only once, when they first wrote to it. */
  async function oldLog() {
    const path = await newPath()
    const [a, b] = [new MemoryAuditLog(), new MemoryAuditLog()]
    const all = [await a.append(record('a1'))]
    b.entries.push(all[0])
    for (const [log, result] of [[b, 'b1'], [a, 'a2'], [a, 'a3'], [b, 'b2']] as const) all.push(await log.append(record(result)))
    await writeFile(path, all.map((entry) => `${canonical(entry)}\n`).join(''))
    return path
  }

  it('is still broken, but can be told from one that somebody changed', async () => {
    const path = await oldLog()
    const hint = /^expected seq 3, found 2\. .*several servers/
    expect(await verifyAuditLog(path)).toEqual({ ok: false, entries: 5, brokenAt: 3, reason: expect.stringMatching(hint) })
    const before = await readFile(path, 'utf8')
    await new FileAuditLog(path).append(record('new'))
    expect((await readFile(path, 'utf8')).startsWith(before)).toBe(true) // nothing is repaired
    expect(await verifyAuditLog(path)).toEqual({ ok: false, entries: 6, brokenAt: 3, reason: expect.stringMatching(hint) })
  })

  it.each<[string, (all: string[]) => string[]]>([
    ['changed an entry', (all) => all.with(3, all[3].replace('a3', 'xx'))],
    ['removed an entry', (all) => all.toSpliced(2, 1)],
    ['copied an entry', (all) => all.toSpliced(3, 0, all[2])],
    ['removed the first entry', (all) => all.slice(1)],
    ['gave the last entry another number, with the right hash', (all) => all.with(-1, forge(all.at(-1)!, { seq: 9 }))],
    ['moved an entry up', (all) => [all[0], all[2], all[3], all[1], all[4]].toSpliced(1, 0, all[4])],
  ])('is not taken for one if somebody also %s', async (_, change) => {
    const path = await oldLog()
    await writeFile(path, change(await lines(path)).map((line) => `${line}\n`).join(''))
    const result = await verifyAuditLog(path)
    expect(result).toMatchObject({ ok: false })
    expect(result).not.toMatchObject({ reason: expect.stringContaining('several servers') })
  })
})
