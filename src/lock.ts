import { createHash, randomUUID } from 'node:crypto'
import { readlinkSync } from 'node:fs'
import { mkdir, readdir, rmdir, unlink, writeFile } from 'node:fs/promises'
import { hostname } from 'node:os'
import { join } from 'node:path'

/** Where this process runs. On another computer, or in another container, its number can belong to another process. */
const here = createHash('sha256').update(hostname() + pidNamespace()).digest('hex').slice(0, 16)

function pidNamespace(): string {
  try {
    return readlinkSync('/proc/self/ns/pid')
  } catch {
    return '' // only Linux has them
  }
}

/** Whether the process with this file is gone. If nobody can say, it is not. */
function isGone(file: string): boolean {
  const [pid, where] = file.split('-')
  if (where !== here) return false
  try {
    process.kill(Number(pid), 0) // only looks for the process
    return false
  } catch (error: any) {
    return error?.code === 'ESRCH'
  }
}

/**
 * A lock for processes on one computer. It is a directory, in which each of them puts a file with a name of its own: who
 * is alone in there has the lock, and the others take their file out and try again. If a process dies, the next one
 * removes its file. Somebody has to do that by hand only if another process has its number by now, or if it ran elsewhere.
 */
export class FileLock {
  /** How the names of all files from here start. */
  private readonly mine = `${process.pid}-${here}-${randomUUID()}`
  private tries = 0
  /** What was in the way at the last try, and since when: the files of others, or the code of an error. */
  private seen: Record<string, number> = {}

  /** `what` is for the error. It comes if one process has not let go of the lock for `timeoutMs`. */
  constructor(
    private readonly path: string,
    private readonly what: string,
    private readonly timeoutMs: number,
  ) {}

  /** Runs `work` while nobody else has the lock. The next call has to wait until this one is done. */
  async hold<T>(work: () => Promise<T>): Promise<T> {
    let me: string | undefined
    while (!(me = await this.enter())) await new Promise((r) => setTimeout(r, 1 + Math.random() * 9))
    try {
      return await work()
    } finally {
      await this.remove(me)
    }
  }

  /** One try. Gives the name of the file that has the lock now, if it worked. */
  private async enter(): Promise<string | undefined> {
    const me = `${this.mine}-${++this.tries}` // so that the others can tell this try from the last one
    let files: string[] = [], problem: any
    try {
      files = await this.files()
      if (!files.length) {
        await mkdir(this.path, { recursive: true })
        await writeFile(join(this.path, me), '')
        files = await this.files() // of two that come at the same time, at least one sees the other here
        if (files.length === 1 && files[0] === me) {
          this.seen = {}
          return me
        }
      }
    } catch (error) {
      problem = error // mostly because somebody is just removing the empty directory: ENOENT, and on macOS also EINVAL
    }
    await this.remove(me) // not only if it is in `files`: the second look can fail
    /** Its process is gone, or it is from here, and could not be removed when it was time. */
    const isLeftover = (file: string) => file.startsWith(this.mine) || isGone(file)
    for (const file of files.filter(isLeftover)) await this.remove(file)

    const now = performance.now()
    const inTheWay = files.filter((file) => !isLeftover(file))
    if (!inTheWay.length) inTheWay.push(String(problem?.code)) // an error, or a leftover that cannot be removed
    this.seen = Object.fromEntries(inTheWay.map((name) => [name, this.seen[name] ?? now]))
    if (Object.values(this.seen).some((since) => now - since > this.timeoutMs)) {
      throw problem ?? new Error(`txfence: ${this.what} is locked by another server (${this.path}). The owner should stop that server if it hangs, or remove the lock if there is none.`)
    }
  }

  /** Without those that the system adds, for example `.DS_Store`, or on a USB stick a `._` file for each one: ours start with a number. */
  private async files(): Promise<string[]> {
    const all = await readdir(this.path).catch((error) => {
      if (error?.code === 'ENOENT') return []
      throw error
    })
    return all.filter((name) => /^\d/.test(name))
  }

  /** The directory goes too, unless somebody else is in there. */
  private async remove(file: string) {
    await unlink(join(this.path, file)).then(() => rmdir(this.path)).catch(() => {})
  }
}
