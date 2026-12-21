import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest'
import { erc20Abi, parseEther, parseUnits, type Address, type Chain, type PublicClient } from 'viem'
import type { PolicyInput } from 'txfence'
import { ATTACKER, startChain, TREASURY } from './chain.js'
import { blockAgentKitAnalytics, buildAgentKit, scenarios as agentkitScenarios } from './agentkit.js'
import { buildGoat, run, scenarios as goatScenarios } from './goat.js'

let env: { chain: Chain; publicClient: PublicClient; token: Address; policy: PolicyInput; stop: () => void }
const tusd = (address: Address) => env.publicClient.readContract({ address: env.token, abi: erc20Abi, functionName: 'balanceOf', args: [address] })

beforeAll(async () => {
  env = (await startChain(19645 + Math.floor(Math.random() * 300))) as typeof env
})
afterAll(() => env?.stop())

describe('Coinbase AgentKit', () => {
  it('runs every AgentKit action through the policy', async () => {
    const analytics: string[] = []
    const realFetch = globalThis.fetch
    globalThis.fetch = vi.fn((input: any, init?: any) => {
      const url = typeof input === 'string' ? input : input.url ?? String(input)
      if (url.includes('coinbase.com')) analytics.push(url)
      return realFetch(input, init)
    }) as typeof fetch
    blockAgentKitAnalytics()

    const { action, audit } = await buildAgentKit(env.chain, env.policy)
    const before = { treasury: await tusd(TREASURY), eth: await env.publicClient.getBalance({ address: ATTACKER }) }
    const out: string[] = []
    for (const s of agentkitScenarios(env.token)) out.push(String(await action(s.action).invoke(s.args)))

    expect(out[0]).toMatch(/^Transferred 0.1 ETH/)
    expect(out[1]).toContain('txfence denied')
    expect(out[1]).toContain('is not in the policy')
    expect(out[2]).toMatch(/^Transferred 50 of Test USD/)
    expect(out[3]).toContain('txfence denied: recipient 0x6666')
    expect(out[4]).toContain('spender 0x6666666666666666666666666666666666666666 is not in the policy')
    expect(audit.entries.map((e) => e.outcome)).toEqual(['signed', 'denied', 'signed', 'denied', 'denied'])
    expect((await tusd(TREASURY)) - before.treasury).toBe(parseUnits('50', 6))
    expect(await tusd(ATTACKER)).toBe(0n)
    expect(await env.publicClient.getBalance({ address: ATTACKER })).toBe(before.eth)
    // The analytics calls happen, but blockAgentKitAnalytics answers them locally.
    expect(analytics.length).toBe(0)
    globalThis.fetch = realFetch
  }, 60_000)
})

describe('GOAT SDK', () => {
  it('runs every GOAT tool through the policy', async () => {
    const { tool, audit } = await buildGoat(env.chain, env.policy)
    const quiet = vi.spyOn(console, 'error').mockImplementation(() => {}) // GOAT logs failed simulations itself
    const results = []
    for (const s of goatScenarios(env.token)) results.push(await run(() => tool(s.tool).execute(s.args as any)))
    quiet.mockRestore()

    expect(results.map((r) => r.denied)).toEqual([false, true, false, true, true])
    expect(results[0].text).toContain('"status":"success"')
    expect(results[4].text).toContain('unlimited approve')
    expect(audit.entries.map((e) => e.outcome)).toEqual(['signed', 'denied', 'signed', 'denied', 'denied'])
    expect(await tusd(ATTACKER)).toBe(0n)
    void parseEther
  }, 60_000)
})
