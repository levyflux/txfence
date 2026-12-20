#!/usr/bin/env node
import { readFile } from 'node:fs/promises'
import { join, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js'
import { privateKeyToAccount } from 'viem/accounts'
import { FileAuditLog, verifyAuditLog } from './audit.js'
import { FileBudgetStore } from './budget.js'
import { createMcpServer } from './mcp.js'

const usage = `txfence-mcp: an MCP server that gives an agent a wallet behind a policy.

Usage:
  TXFENCE_PRIVATE_KEY=0x… txfence-mcp --policy policy.json --rpc 196=https://xlayerrpc.okx.com [options]
  txfence-mcp verify-audit [--state DIR]

Options:
  --policy FILE        Policy JSON (required)
  --rpc ID=URL         RPC endpoint per chain id; repeat for several chains
  --state DIR          Where budgets and the audit log live (default ./.txfence)
  --simulate           Simulate each transaction with eth_simulateV1 before signing
  --approvals MODE     elicitation (default: ask the person in the MCP client) or none
  --scope NAME         Budget scope, to run several wallets on one state dir

The private key is read from TXFENCE_PRIVATE_KEY and never exposed to the agent.
For production, use the library with a KMS or HSM backed signer instead of a raw key.
`

const log = (msg: string) => process.stderr.write(`[txfence] ${msg}\n`)

async function main() {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      policy: { type: 'string' },
      rpc: { type: 'string', multiple: true },
      state: { type: 'string', default: '.txfence' },
      simulate: { type: 'boolean', default: false },
      approvals: { type: 'string', default: 'elicitation' },
      scope: { type: 'string' },
      help: { type: 'boolean', short: 'h' },
    },
  })
  if (values.help) return void process.stdout.write(usage)
  const state = resolve(values.state!)

  if (positionals[0] === 'verify-audit') {
    const result = await verifyAuditLog(join(state, 'audit.jsonl'))
    process.stdout.write(result.ok ? `ok: ${result.entries} entries, head ${result.head}\n` : `BROKEN at entry ${result.brokenAt}: ${result.reason}\n`)
    process.exit(result.ok ? 0 : 1)
  }

  if (!values.policy) throw new Error(`--policy is required\n\n${usage}`)
  const key = process.env.TXFENCE_PRIVATE_KEY
  if (!key || !/^0x[0-9a-fA-F]{64}$/.test(key)) throw new Error('TXFENCE_PRIVATE_KEY must be set to a 0x-prefixed 32-byte hex key')
  if (values.approvals !== 'elicitation' && values.approvals !== 'none') throw new Error('--approvals must be elicitation or none')

  const rpc: Record<number, string> = {}
  for (const entry of values.rpc ?? []) {
    const m = /^(\d+)=(https?:\/\/.+)$/.exec(entry)
    if (!m) throw new Error(`--rpc expects ID=URL, got ${entry}`)
    rpc[Number(m[1])] = m[2]
  }

  const policy = JSON.parse(await readFile(resolve(values.policy), 'utf8'))
  const signer = privateKeyToAccount(key as `0x${string}`)
  const { server, fence } = createMcpServer({
    signer,
    policy,
    rpc,
    simulate: values.simulate,
    approvals: values.approvals,
    budgetScope: values.scope,
    store: new FileBudgetStore(join(state, 'budget.json')),
    audit: new FileAuditLog(join(state, 'audit.jsonl')),
  })
  await server.connect(new StdioServerTransport())
  log(`wallet ${fence.account.address} on ${fence.policy.chains.join(', ')}; rpc for ${Object.keys(rpc).join(', ') || 'none'}; state in ${state}`)
}

main().catch((error) => {
  log(error?.message ?? String(error))
  process.exit(1)
})
