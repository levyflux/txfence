import { safeText } from './evaluate.js'

/** What `make` returns, or the other text if it fails. */
const attempt = (make: () => string, other = '') => { try { return make() } catch { return other } }

/** A piece of a URL as it is, decoded, and escaped for a URL or for JSON. */
const forms = (piece: string) => {
  const plain = attempt(() => decodeURIComponent(piece), piece)
  return [piece, plain, encodeURIComponent(plain)].flatMap((form) => [form, form.replaceAll('/', '\\/')])
}

/** What a server can repeat of a URL: all of it, or only its host, path, keys or password. */
function parts(url: string): string[] {
  // Errors have a wrong URL, for example one without a scheme, as it is.
  const { hostname = '', pathname = '', search = '', username = '', password = '' }: Partial<URL> = URL.canParse(url) ? new URL(url) : {}
  const values = [username, ...pathname.split('/'), ...search.slice(1).split('&').map((pair) => pair.slice(pair.indexOf('=') + 1))]
  const login = attempt(() => btoa(decodeURIComponent(`${username}:${password}`))) // as in the Authorization header
  return [
    ...[url, pathname + search, pathname, /\W/.test(hostname) ? hostname : '', password].filter((piece) => piece.length > 1).flatMap(forms),
    // Shorter words, like "v2" or the host in http://node:8545, are no secrets, and the text needs them.
    ...[...values, login, ...url.split(/[^\w-]+/)].flatMap(forms).filter((word) => word.length >= 8),
  ]
}

/**
 * Takes out of a text what only the owner should have: URLs, because the URL of a node often has an API key, the content of
 * requests, and hex data longer than a hash, because it can be a signed transaction that anyone could still send. Parts of
 * the given `urls` are taken out on their own too. The result is one line, and short: a gateway can answer with a whole page.
 */
export function redact(text: string, urls: string[] = []): string {
  const clean = () => {
    // The longest part first: otherwise the rest of it stays. Each on its own: one pattern for all of them can block for seconds.
    const known = [...new Set(urls.filter((url) => typeof url === 'string').flatMap(parts))].sort((a, b) => b.length - a.length)
    const secrets = [
      /[a-z][a-z\d+.-]{0,15}:(\\{0,3}\/){2}[^\s"'<>]+/gi,
      /Request body: .*/g, // as viem writes it
      // As a server repeats it in JSON or in a log, up to its end or cut off.
      /\\{0,3}["']?\bparams(\\{0,3}["']|&quot;)?\s*[:=]\s*[[{]([^]*\]\s*\}|[^]*)/gi,
      /(?!\d{65,78}(?![\da-f]))(0x)?[\da-f]{65,}/gi, // but no amounts, which have up to 78 digits
      ...known.map((part) => new RegExp(part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'gi')),
    ]
    // Two limits keep a very long answer from blocking the search: the length of a scheme, and that of the text. The largest
    // transaction that nodes accept, 128 KB, still fits in.
    return secrets.reduce((rest, secret) => rest.replace(secret, '[hidden]'), text.slice(0, 300_000))
  }
  // If it fails, for example because a URL is too long to look for, that must not become the answer for a payment that may be out.
  return cut(safeText(attempt(clean, '[hidden]'), Infinity), 500)
}

/**
 * The text, cut to `max` characters, but not through a word: what is left of a secret that the cut goes through could not
 * be found by a later redaction with more URLs, as the fence does with the reasons that a simulator gives.
 */
function cut(text: string, max: number): string {
  if (text.length <= max) return text
  const start = text.slice(0, max)
  // Words as `parts` splits a URL into them. Up to 200 characters go, enough for a key, but not all of a text without spaces.
  return `${/[\w-]/.test(text[max]) ? start.replace(/[\w-]{1,200}$/, '') : start}…`
}

/**
 * Why something failed, in the words of whoever turned it down. This is what the agent and the audit log get instead of
 * `error.message`, because viem puts the URL and the whole request in there.
 */
export function reason(error: any, urls: string[] = []): string {
  const all: any[] = [] // the error and what caused it, innermost first
  for (let e = error; e && all.length < 10; e = e.cause) all.unshift(e)
  // viem passes on the short message of a cause, but from another copy of viem it takes the full text as details. The words
  // of the node are then in the innermost error with that short message.
  const source = all.find((e) => e.shortMessage && e.shortMessage === error.shortMessage) ?? error
  // In more lines, viem explains what is wrong with an input. But if a server failed, they have the URL and the request.
  const explained = source?.shortMessage && [source.shortMessage].concat((!all.some((e) => e.url) && source.metaMessages) || []).join(' ')
  // If a node only says that a contract refused to answer, viem can know why.
  const details = source?.name === 'ContractFunctionRevertedError' && source.details === 'execution reverted' ? '' : source?.details
  const text = [details, explained, source?.message].find((t) => t && typeof t === 'string') ?? String(error)
  const status = all.map((e) => e.status).find((s) => s >= 400 && s < 600)
  return `${redact(text, [...urls, ...all.map((e) => e.url)])}${status ? ` (HTTP ${status})` : ''}`
}
