import { Localnet } from '@algosdk/future'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { BackendType } from '@aztec-foundation/bb.js'
import {
  buildVerificationGroup,
  circuits,
  createProver,
  PublicInputsLengthError,
  type Proof,
  type Prover,
} from '../../src/index.js'
import { depositInputs } from '../sample-inputs.js'

const localnet = new Localnet()
let prover: Prover
let proof: Proof

beforeAll(async () => {
  try {
    await localnet.algod.status().do()
  } catch (error) {
    throw new Error(
      'LocalNet is not reachable at http://localhost:4001. Start it with `algokit localnet start` before running test:localnet.',
      { cause: error },
    )
  }

  prover = await createProver({ backend: BackendType.Wasm, threads: 1 })
  proof = await prover.deposit(depositInputs())
})

afterAll(async () => {
  await prover?.dispose()
})

async function groupFor(proof: Uint8Array, publicInputs: Uint8Array) {
  const feePayer = await localnet.generateAccount({ fund: 10_000_000n })
  return buildVerificationGroup({
    algod: localnet.algod,
    verificationKey: circuits.deposit.vk,
    proof,
    publicInputs,
    feePayer,
  })
}

describe('on-chain verification', () => {
  it('accepts an SDK-generated proof', async () => {
    const { group, verifierAddress, plan } = await groupFor(proof.proof, proof.publicInputs)
    expect(plan.groupSize).toBe(plan.proofChunks + plan.paddingDonors + 2)

    const result = await group.execute(localnet.algod)
    expect(result.confirmedRound).toBeGreaterThan(0n)
    expect(verifierAddress.toString()).toHaveLength(58)
  })

  it('rejects tampered public inputs', async () => {
    const publicInputs = proof.publicInputs.slice()
    publicInputs[publicInputs.length - 1] ^= 0x01
    const { group, rejectionReason } = await groupFor(proof.proof, publicInputs)

    const error = await group.execute(localnet.algod).then(
      () => undefined,
      (error: Error) => error,
    )
    expect(error).toBeInstanceOf(Error)
    expect(rejectionReason(error!)).toBeDefined()
  })

  it('rejects public inputs of the wrong length', async () => {
    const feePayer = await localnet.generateAccount({ fund: 10_000_000n })
    await expect(
      buildVerificationGroup({
        algod: localnet.algod,
        verificationKey: circuits.deposit.vk,
        proof: proof.proof,
        publicInputs: proof.publicInputs.subarray(0, 32),
        feePayer,
      }),
    ).rejects.toThrow(PublicInputsLengthError)
  })
})
