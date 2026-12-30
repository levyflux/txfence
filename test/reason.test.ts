import { describe, expect, it } from 'vitest'
import { HttpRequestError, InternalRpcError, InvalidAddressError, LimitExceededRpcError, maxUint256, RpcRequestError, TimeoutError, TransactionExecutionError } from 'viem'
import { reason, redact } from '../src/reason.js'

const KEY = 'k3yAbCdEf0123456789'
const url = `https://eth.node.example/v2/${KEY}?apikey=t0k3n-9f8e7d6c5b4a`
const signed = `02f86c${'ab'.repeat(110)}`
const body = { method: 'eth_sendRawTransaction', params: [`0x${signed}`] }
/** The way viem reports an error of the node for `sendTransaction`. */
const sending = (cause: any) => new TransactionExecutionError(cause, { account: null, to: `0x${'11'.repeat(20)}`, value: 5n } as any)
const http = (details: string, status?: number) => sending(new HttpRequestError({ url, body, status, details }))
/** An error as another copy of viem makes it, for example the one that a signer uses. */
const copy = (error: any) => Object.assign(new Error(error.message), error)
const rpc = (message: string, more = {}) => sending(new InternalRpcError(new RpcRequestError({ url, body, error: { code: -32603, message }, ...more })))

describe('the reason of an error', () => {
  it.each<[string, unknown, string]>([
    ['the words of the node', rpc('txpool is full'), 'txpool is full'],
    ['the words of the node with the HTTP status', rpc('limit reached', { status: 429 }), 'limit reached (HTTP 429)'],
    ['the words of the node, even if they are few', sending(new RpcRequestError({ url, body, error: { code: 3, message: 'execution reverted' } })), 'execution reverted'],
    ['the words of the node about wrong params', rpc('invalid params: missing value for required argument 0'), 'invalid params: missing value for required argument 0'],
    ['the words of a gateway', http('slow down', 429), 'slow down (HTTP 429)'],
    ['the words of viem if a gateway says nothing', http('', 403), 'HTTP request failed. (HTTP 403)'],
    ['the message of fetch if there is no connection, without the IP address', sending(new HttpRequestError({ url, body, cause: new TypeError('fetch failed', { cause: new Error('connect ECONNREFUSED 10.0.0.7:8545') }) })), 'fetch failed'],
    ['the words of viem if there is no answer', sending(new TimeoutError({ url, body })), 'The request timed out.'],
    ['the meaning of the code if the node says nothing', sending(new LimitExceededRpcError(new RpcRequestError({ url, body, error: { code: -32005, message: '' } }))), 'Request exceeds defined limit.'],
    ['what a signer says about a request of its own that failed', sending(new Error('daily limit reached, ask the owner', { cause: new HttpRequestError({ url, body, status: 403, details: 'Forbidden' }) })), 'daily limit reached, ask the owner (HTTP 403)'],
    ['the words of a service that is asked with another copy of viem', sending(copy(new HttpRequestError({ url, body, status: 401, details: 'key is locked' }))), 'key is locked (HTTP 401)'],
    ['the short message of another library', sending(Object.assign(new Error('no gas (transaction="0x02f8", version=6)'), { shortMessage: 'no gas' })), 'no gas'],
    ['all that viem says about wrong input', sending(new InvalidAddressError({ address: '0x12' })), 'Address "0x12" is invalid. - Address must be a hex value of 20 bytes (40 hex characters). - Address must match its checksum counterpart.'],
    ['the message of any other error', new Error('key is locked'), 'key is locked'],
    ['the message of any other error during a payment', sending(new Error('key is locked')), 'key is locked'],
    ['whatever was thrown', 'key is locked', 'key is locked'],
    ['the message if the details are no text', Object.assign(new Error('key is locked'), { details: [{ code: 7 }] }), 'key is locked'],
  ])('is %s', (_, error, expected) => {
    expect(reason(error)).toBe(expected)
  })

  it.each<[string, string, string]>([
    ['the URL', `upstream ${url} failed`, 'upstream [hidden] failed'],
    ['the URL with escaped slashes', `{"url":"${url.replaceAll('/', '\\/')}"}`, '{"url":"[hidden]"}'],
    ['any other URL', 'request to wss://user:pa55@other.example/abc failed', 'request to [hidden] failed'],
    ['any other URL with escaped slashes', '{"url":"https:\\/\\/other.example\\/abc"}', '{"url":"[hidden]"}'],
    ['the URL without its scheme', `no answer from eth.node.example:443/v2/${KEY}`, 'no answer from [hidden]:443[hidden]'],
    ['the host', 'getaddrinfo ENOTFOUND eth.node.example', 'getaddrinfo ENOTFOUND [hidden]'],
    ['the path', `Cannot POST /v2/${KEY}?apikey=t0k3n-9f8e7d6c5b4a`, 'Cannot POST [hidden]'],
    ['the key', `project ${KEY} is over its limit`, 'project [hidden] is over its limit'],
    ['the key, but what comes right after it', `key=${KEY},code=-32000,msg=insufficient funds for gas`, 'key=[hidden],code=-32000,msg=insufficient funds for gas'],
    ['the key in small letters', `project ${KEY.toLowerCase()} is over its limit`, 'project [hidden] is over its limit'],
    ['the key in the query', 'unknown apikey t0k3n-9f8e7d6c5b4a', 'unknown apikey [hidden]'],
    ['a signed transaction', `rejected 0x${signed}: no room`, 'rejected [hidden]: no room'],
    ['a signed transaction without 0x', `rejected ${signed.toUpperCase()}`, 'rejected [hidden]'],
    ['what was asked', 'cannot read {"method":"eth_sign","params":[{"to":[]},"open sesame"]}, sorry', 'cannot read {"method":"eth_sign",[hidden], sorry'],
    ['what was asked, but the reason after it', 'request {"method":"eth_sign","params":["open sesame"]} failed: txpool is full [tried 2 nodes]', 'request {"method":"eth_sign",[hidden] failed: txpool is full [tried 2 nodes]'],
    ['what was asked, cut off and with escaped quotes', '"cannot read {\\"method\\":\\"eth_sign\\",\\"params\\": [{\\"to\\":\\"0x12\\"},\\"open ses...', '"cannot read {\\"method\\":\\"eth_sign\\",[hidden]'],
    ['what was asked, as Node prints it', "cannot handle { method: 'eth_sign', params: [ { to: [] }, 'open sesame' ] }, sorry", "cannot handle { method: 'eth_sign', [hidden], sorry"],
    ['what was asked, as Python prints it', "Request(method='eth_sign', params=['open sesame']), sorry", "Request(method='eth_sign', [hidden]"],
    ['what was asked, on an HTML page', '<pre>{&quot;method&quot;:&quot;eth_sign&quot;,&quot;params&quot;:[&quot;open sesame&quot;]}</pre>', '<pre>{&quot;method&quot;:&quot;eth_sign&quot;,&quot;[hidden]</pre>'],
  ])('does not repeat %s', (_, words, expected) => {
    expect(reason(rpc(words))).toBe(expected)
  })

  it.each<[string, string, string]>([
    ['has eight characters', 'https://node.example/v2/s3cr3tK3', 's3cr3tK3'],
    ['has dots', 'https://node.example/v2/ab12cd.ef34gh.ij56kl', 'ab12cd.ef34gh.ij56kl'],
    ['is in base64', 'https://node.example/?a=b&key=aB3+dE6/gH9+kL2/mN5=', 'aB3+dE6/gH9+kL2/mN5='],
    ['is escaped in the URL', 'https://node.example/?key=aB3%2BdE6%2FgH9%3D', 'aB3+dE6/gH9='],
    ['is escaped in the answer', 'https://node.example/?key=aB3+dE6/gH9=', 'aB3%2bdE6%2fgH9%3d'],
    ['is escaped in both', 'https://node.example/?key=aB3%2BdE6%2FgH9%3D', 'aB3%2BdE6%2FgH9%3D'],
    ['is escaped in part', 'https://node.example/?key=aB3%2BdE6/gH9=', 'aB3%2BdE6/gH9='],
    ['is escaped as in JSON', 'https://node.example/?key=aB3+dE6/gH9=', 'aB3+dE6\\/gH9='],
    ['is a password', 'https://me:pa55.w0rd@node.example', 'pa55.w0rd'],
    ['is a password with a percent sign', 'https://me:pa55%w0rd@node.example', 'pa55%w0rd'],
    ['is a short password', 'https://me:pa55@node.example', 'pa55'],
    ['is a password in a header', 'https://me:pa55%20w0rd@node.example', btoa('me:pa55 w0rd')],
    ['is in a URL without a scheme', 'node.example/v2/ab12cd.ef', 'node.example/v2/ab12cd.ef'],
  ])('does not repeat a key that %s', (_, url, key) => {
    expect(reason(new HttpRequestError({ url, details: `no access with ${key} today` }))).toBe('no access with [hidden] today')
  })

  it('keeps addresses, hashes, amounts and short words of the URL', () => {
    const words = `eth v2: nonce of 0x${'11'.repeat(20)} is used by 0x${'22'.repeat(32)}, which sends ${maxUint256} or ${maxUint256}n`
    expect(reason(rpc(words))).toBe(words)
    const local = new HttpRequestError({ url: 'http://node:8545', details: 'the node is syncing/busy' })
    expect(reason(local)).toBe('the node is syncing/busy')
  })

  it('does not repeat the URL and the request if a signer puts the full text of viem into its own error', () => {
    const { message } = new HttpRequestError({ url, body: { method: 'personal_sign', params: [{ to: [] }, 'open sesame'] }, details: 'key is locked' })
    expect(reason(sending(new Error(`signing failed: ${message}`)))).toMatch(/^signing failed: HTTP request failed\. +URL: \[hidden\] \[hidden\] +Details: key is locked Version: viem@[\d.]+$/)
  })

  it('does not repeat a short path or a key in the host', () => {
    expect(redact('Cannot POST /s3cret', ['https://node.example/s3cret?v=2'])).toBe('Cannot POST [hidden]')
    expect(redact('Cannot POST /?key=s3cret', ['https://node.example/?key=s3cret'])).toBe('Cannot POST [hidden]')
    expect(redact(`unknown key ${KEY}`, [`https://${KEY}.node.example`])).toBe('unknown key [hidden]')
  })

  it('does not repeat parts of URLs that it is told about', () => {
    expect(reason(new Error(`limit for ${KEY} reached`))).toContain(KEY) // it cannot know
    const unset = process.env.TXFENCE_NOT_SET!
    expect(reason(new Error(`limit for ${KEY} reached`), ['not a URL', unset, url])).toBe('limit for [hidden] reached')
    // The longer path first: otherwise the rest of it stays.
    expect(redact('Cannot POST /a/my key', ['https://node.example/a', 'https://node.example/a/my%20key'])).toBe('Cannot POST [hidden]')
  })

  it('never fails or blocks, even if the URL is very long', () => {
    const long = `https://node.example/${'ab12/cd34-'.repeat(2000)}`
    for (let i = 0; i < 3; i++) expect(redact('txpool is full', [long])).toBe('txpool is full')
    const tooLong = `https://node.example/?key=${'a.~!$*()+,;:@'.repeat(100_000)}`
    expect(redact(`limit for ${KEY} reached`, [url, tooLong])).toMatch(/^(limit for )?\[hidden\]( reached)?$/)
    expect(reason(sending(new Error('')))).toMatch(/^An error occurred\./)
  })

  // A later redaction with more URLs, as the fence does with the reasons that a simulator gives, then still finds all of a key.
  it('cuts a long text before a word that the cut would go through', () => {
    expect(redact(`${'a '.repeat(248)}${KEY} more`)).toBe(`${'a '.repeat(248)}…`)
    expect(redact(`${'a '.repeat(249)}bc d`)).toBe(`${'a '.repeat(249)}bc…`)
  })

  it('stays short and on one line', () => {
    const text = reason(http(`<html>\n${'word '.repeat(1000)}`, 502))
    expect(text).toMatch(/^<html> word .*… \(HTTP 502\)$/)
    expect(text.length).toBeLessThan(520)
    expect(reason(rpc(`rejected 0x${'ab'.repeat(128 * 1024)}: no room`))).toBe('rejected [hidden]: no room') // the largest one that nodes accept
    expect(reason(http(`${'f'.repeat(300_000)} and more`, 502))).toBe('[hidden] (HTTP 502)') // it does not read that far
    expect(reason(http('f'.repeat(10_000_000), 502))).toBe('[hidden] (HTTP 502)')
    expect(reason(http('x'.repeat(10_000_000), 502))).toMatch(/^x+… \(HTTP 502\)$/)
    expect(reason(http('7'.repeat(10_000_000), 502))).toBe('[hidden] (HTTP 502)')
    expect(reason(http('"params":['.repeat(1_000_000), 502))).toBe('[hidden] (HTTP 502)')
  })
})
