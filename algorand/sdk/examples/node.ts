/**
 * Prove a deposit with bb.js and verify it on LocalNet.
 *
 * Start LocalNet first: `algokit localnet start`.
 * Run with: `pnpm tsx examples/node.ts` from algorand/sdk.
 */
import { Localnet } from '@algosdk/future'
import { buildVerificationGroup, circuits, createProver } from '../src/index.js'

const deposit = {
  outOwnerHash: '0x29d4363b7a4fcf17616f8b42aa249d6979154c2e114bf72a63009077fedd0393' as const,
  outAmount: 25n,
  outBlinding: '0x0bb9' as const,
  outOwnerChainAddress: '0x14857ee1d819e427043cc1b6f1a5840b0674bbbf077065c0c750e20359a58694' as const,
  utxoLeaf: '0x0dea2cf49c713730b68eddf707424478ec36f834b1850eef061fb76fcf51894a' as const,
  depositAmount: 25n,
}

const prover = await createProver({ threads: 1 })
try {
  const proof = await prover.deposit(deposit)
  console.log(`proved deposit: ${proof.proof.length} proof bytes, ${proof.publicInputs.length / 32} public inputs`)
  console.log(`local verification: ${await prover.verifyLocal({ ...proof, verificationKey: circuits.deposit.vk })}`)

  const localnet = new Localnet()
  const feePayer = await localnet.generateAccount({ fund: 10_000_000n })
  const { group, verifierAddress, plan } = await buildVerificationGroup({
    algod: localnet.algod,
    verificationKey: circuits.deposit.vk,
    proof: proof.proof,
    publicInputs: proof.publicInputs,
    feePayer,
  })

  console.log(`verifier ${verifierAddress} needs ${plan.groupSize} transactions`)

  // The caller decides what to do with the group: simulate it, or add app
  // calls and execute it.
  const { simulateResponse } = await group.simulate(localnet.algod)
  console.log(`simulated: ${simulateResponse.txnGroups.length} transaction group(s)`)
} finally {
  await prover.dispose()
}
