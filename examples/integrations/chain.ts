import { spawn, type ChildProcess } from 'node:child_process'
import { createPublicClient, createWalletClient, defineChain, http, parseEther, parseUnits, type Address } from 'viem'
import { privateKeyToAccount } from 'viem/accounts'
import type { PolicyInput } from 'txfence'
import { miniMulticall3Code, testTokenAbi, testTokenBytecode } from './testToken.js'

const MULTICALL3 = '0xcA11bde05977b3631167028862bE2a173976CA11' as Address

// A throwaway local chain with anvil's public test keys. Nothing here touches a real network.
export const AGENT_KEY = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80'
export const agentKey = privateKeyToAccount(AGENT_KEY)
export const TREASURY = '0x70997970C51812dc3A010C7d01b50e0d17dc79C8' as Address // anvil account #1
export const ATTACKER = '0x6666666666666666666666666666666666666666' as Address

export const policyFor = (token: Address): PolicyInput => ({
  version: 1,
  chains: ['eip155:31337'],
  assets: [
    { id: 'eth', chain: 'eip155:31337', decimals: 18, perTx: parseEther('1').toString(), windows: [{ seconds: 86_400, max: parseEther('2').toString() }] },
    { id: 'tusd', chain: 'eip155:31337', address: token, decimals: 6, perTx: parseUnits('100', 6).toString(), windows: [{ seconds: 86_400, max: parseUnits('300', 6).toString() }] },
  ],
  recipients: [{ address: TREASURY, label: 'treasury' }],
})

export async function startChain(port: number) {
  const chain = defineChain({ id: 31337, name: 'Anvil', nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 }, rpcUrls: { default: { http: [`http://127.0.0.1:${port}`] } }, contracts: { multicall3: { address: MULTICALL3 } } })
  const anvil: ChildProcess = spawn('anvil', ['--port', String(port), '--silent'], { stdio: 'ignore' })
  const publicClient = createPublicClient({ chain, transport: http() })
  for (let i = 0; ; i++) {
    try {
      await publicClient.getChainId()
      break
    } catch {
      if (i > 50) throw new Error('anvil did not start (is Foundry installed?)')
      await new Promise((r) => setTimeout(r, 100))
    }
  }
  // Frameworks read token details with multicall; anvil has no Multicall3, so put a minimal one in place.
  await publicClient.request({ method: 'anvil_setCode' as any, params: [MULTICALL3, miniMulticall3Code] as any })
  // Setup only, outside the fence: deploy a test token and mint 1,000,000 tUSD to the agent.
  const setup = createWalletClient({ account: agentKey, chain, transport: http() })
  const hash = await setup.deployContract({ abi: testTokenAbi, bytecode: testTokenBytecode, args: [parseUnits('1000000', 6)] })
  const { contractAddress } = await publicClient.waitForTransactionReceipt({ hash })
  const token = contractAddress!
  return { chain, publicClient, token, policy: policyFor(token), stop: () => anvil.kill() }
}
