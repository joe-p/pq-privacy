import fs from 'node:fs'
import path from 'node:path'
import { BackendType } from '@aztec-foundation/bb.js'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import {
  bytes32ToField,
  circuits,
  createProver,
  PublicInputsLengthError,
  type Prover,
} from '../../src/index.js'
import { depositInputs, spend2x2Inputs, withdrawInputs } from '../sample-inputs.js'

let prover: Prover

beforeAll(async () => {
  prover = await createProver({ backend: BackendType.Wasm, threads: 1 })
})

afterAll(async () => {
  await prover.dispose()
})

function fixture(name: string): string[] {
  return JSON.parse(fs.readFileSync(path.join(import.meta.dirname, '..', 'fixtures', `${name}.json`), 'utf-8'))
}

function publicInputFieldElements(bytes: Uint8Array): string[] {
  const elements: string[] = []
  for (let offset = 0; offset < bytes.length; offset += 32) {
    elements.push(bytes32ToField(bytes.subarray(offset, offset + 32)))
  }
  return elements
}

describe('proving', () => {
  it('deposit', async () => {
    const proof = await prover.deposit(depositInputs())
    expect(publicInputFieldElements(proof.publicInputs)).toEqual(fixture('deposit'))
    await expect(
      prover.verifyLocal({ ...proof, verificationKey: circuits.deposit.vk }),
    ).resolves.toBe(true)
  })

  it('spend_2x2', async () => {
    const proof = await prover.spend2x2(spend2x2Inputs())
    expect(publicInputFieldElements(proof.publicInputs)).toEqual(fixture('spend_2x2'))
    await expect(
      prover.verifyLocal({ ...proof, verificationKey: circuits.spend_2x2.vk }),
    ).resolves.toBe(true)
  })

  it('withdraw', async () => {
    const proof = await prover.withdraw(withdrawInputs())
    expect(publicInputFieldElements(proof.publicInputs)).toEqual(fixture('withdraw'))
    await expect(
      prover.verifyLocal({ ...proof, verificationKey: circuits.withdraw.vk }),
    ).resolves.toBe(true)
  })
})

describe('negative verification', () => {
  it('rejects a tampered proof', async () => {
    const proof = await prover.deposit(depositInputs())
    const tampered = proof.proof.slice()
    tampered[tampered.length - 1] ^= 0x01
    await expect(
      prover.verifyLocal({ proof: tampered, publicInputs: proof.publicInputs, verificationKey: circuits.deposit.vk }),
    ).resolves.toBe(false)
  })

  it('rejects tampered public inputs', async () => {
    const proof = await prover.deposit(depositInputs())
    const publicInputs = proof.publicInputs.slice()
    publicInputs[publicInputs.length - 1] ^= 0x01
    await expect(
      prover.verifyLocal({ proof: proof.proof, publicInputs, verificationKey: circuits.deposit.vk }),
    ).resolves.toBe(false)
  })

  it('rejects a mutated verification key', async () => {
    const proof = await prover.deposit(depositInputs())
    const vk = circuits.deposit.vk.slice()
    vk[vk.length - 1] ^= 0x01
    await expect(
      prover.verifyLocal({ proof: proof.proof, publicInputs: proof.publicInputs, verificationKey: vk }),
    ).resolves.toBe(false)
  })

  it('rejects public inputs of the wrong length for the key', async () => {
    const proof = await prover.deposit(depositInputs())
    await expect(
      prover.verifyLocal({ ...proof, verificationKey: circuits.spend_2x2.vk }),
    ).rejects.toThrow(PublicInputsLengthError)
  })
})
