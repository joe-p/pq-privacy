import { Barretenberg, BackendType, UltraHonkBackend } from '@aztec-foundation/bb.js'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import {
  circuits,
  checkVerificationKey,
  logNFromVerificationKey,
  publicInputCountFromVerificationKey,
  VERIFICATION_KEY_LENGTH,
} from '../../src/index.js'

let api: Barretenberg

beforeAll(async () => {
  api = await Barretenberg.new({ backend: BackendType.Wasm, threads: 1 })
})

afterAll(async () => {
  await api.destroy()
})

describe('committed circuit artifacts', () => {
  for (const [name, circuit] of Object.entries(circuits)) {
    it(`${name}: bb.js derives the committed verification key`, async () => {
      const backend = new UltraHonkBackend(circuit.artifact.bytecode, api)
      const vk = await backend.getVerificationKey({ verifierTarget: 'evm' })
      expect(Buffer.from(vk).equals(Buffer.from(circuit.vk))).toBe(true)
    })

    it(`${name}: the verification key has the on-chain layout`, () => {
      expect(circuit.vk.length).toBe(VERIFICATION_KEY_LENGTH)
      expect(() => checkVerificationKey(circuit.vk)).not.toThrow()
      expect(logNFromVerificationKey(circuit.vk)).toBeGreaterThanOrEqual(1)
      expect(publicInputCountFromVerificationKey(circuit.vk)).toBeGreaterThan(0)
    })
  }
})

describe('verification key validation', () => {
  it('rejects a truncated verification key', () => {
    expect(() => checkVerificationKey(circuits.deposit.vk.subarray(0, 100))).toThrow()
  })

  it('rejects a non-empty high header byte', () => {
    const vk = circuits.deposit.vk.slice()
    vk[0] = 1
    expect(() => checkVerificationKey(vk)).toThrow()
  })
})
