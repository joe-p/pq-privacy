import { POSEIDON2_BN254_T2_AVM, POSEIDON2_BN254_T3, POSEIDON2_BN254_T8 } from './poseidon2-params.generated.js'
import { InvalidInputError } from './errors.js'

/** The BN254 scalar field modulus, as a bigint */
export const BN254_MODULUS = 21888242871839275222246405745257275088548364400416034343698204186575808495617n

/** A Poseidon2 instantiation: state width, round counts and round constants */
export type Poseidon2Params = {
  t: number
  roundsF: number
  roundsP: number
  /** The internal matrix diagonal minus one, as the reference implementation stores it */
  matDiagM1: bigint[]
  externalRc: bigint[][]
  internalRc: bigint[]
}

export { POSEIDON2_BN254_T2_AVM, POSEIDON2_BN254_T3, POSEIDON2_BN254_T8 }

/** Reduce a bigint into the BN254 scalar field */
export function toField(value: bigint): bigint {
  const reduced = value % BN254_MODULUS
  return reduced < 0n ? reduced + BN254_MODULUS : reduced
}

/** A field element as the canonical 0x-prefixed hex string the circuits and SDK inputs use */
export function fieldToHex(value: bigint): `0x${string}` {
  return `0x${toField(value).toString(16).padStart(64, '0')}`
}

/** Parse a 0x-prefixed hex field element */
export function fieldFromHex(value: string): bigint {
  if (!/^0x[0-9a-fA-F]+$/.test(value)) {
    throw new InvalidInputError(`not a 0x-prefixed hex field element: ${value}`)
  }
  return toField(BigInt(value))
}

function sbox(params: Poseidon2Params, value: bigint): bigint {
  // d = 5 for all BN254 instantiations used here
  const squared = (value * value) % BN254_MODULUS
  const quartic = (squared * squared) % BN254_MODULUS
  return (value * quartic) % BN254_MODULUS
}

/** The 4x4 MDS matrix `[[5,7,1,3],[4,6,1,1],[1,3,5,7],[1,1,4,6]]`, as in the reference implementation */
function matmulM4(state: bigint[]): void {
  const mod = BN254_MODULUS
  const t0 = (state[0] + state[1]) % mod
  const t1 = (state[2] + state[3]) % mod
  const t2 = (2n * state[1] + t1) % mod
  const t3 = (state[3] * 2n + t0) % mod
  const t4 = (4n * t1 + t3) % mod
  const t5 = (4n * t0 + t2) % mod
  const t6 = (t3 + t5) % mod
  const t7 = (t2 + t4) % mod
  state[0] = t6
  state[1] = t5
  state[2] = t7
  state[3] = t4
}

function matmulExternal(params: Poseidon2Params, state: bigint[]): void {
  const mod = BN254_MODULUS
  switch (params.t) {
    case 2: {
      const sum = (state[0] + state[1]) % mod
      state[0] = (state[0] + sum) % mod
      state[1] = (state[1] + sum) % mod
      return
    }
    case 3: {
      const sum = (state[0] + state[1] + state[2]) % mod
      for (let i = 0; i < 3; i++) state[i] = (state[i] + sum) % mod
      return
    }
    default: {
      if (params.t % 4 !== 0) throw new InvalidInputError(`unsupported Poseidon2 width: ${params.t}`)
      for (let i = 0; i < params.t; i += 4) {
        const chunk = state.slice(i, i + 4)
        matmulM4(chunk)
        for (let j = 0; j < 4; j++) state[i + j] = chunk[j]!
      }

      // Second cheap matrix for t > 4: each element gets the sum of its residue class
      const stored = [0n, 0n, 0n, 0n]
      for (let l = 0; l < 4; l++) {
        stored[l] = state[l]!
        for (let j = 1; j < params.t / 4; j++) stored[l] = (stored[l]! + state[4 * j + l]!) % mod
      }
      for (let i = 0; i < params.t; i++) state[i] = (state[i]! + stored[i % 4]!) % mod
    }
  }
}

function matmulInternal(params: Poseidon2Params, state: bigint[]): void {
  const mod = BN254_MODULUS
  switch (params.t) {
    case 2: {
      const sum = (state[0]! + state[1]!) % mod
      state[0] = (state[0]! + sum) % mod
      state[1] = (2n * state[1]! + sum) % mod
      return
    }
    case 3: {
      const sum = (state[0]! + state[1]! + state[2]!) % mod
      state[0] = (state[0]! + sum) % mod
      state[1] = (state[1]! + sum) % mod
      state[2] = (2n * state[2]! + sum) % mod
      return
    }
    default: {
      let sum = 0n
      for (const value of state) sum = (sum + value) % mod
      // The table stores the internal diagonal minus one, so this is
      // `state[i] * diag[i] + sum` with `diag = matDiagM1[i] + 1`.
      for (let i = 0; i < params.t; i++) {
        state[i] = (state[i]! * params.matDiagM1[i]! + sum) % mod
      }
    }
  }
}

/**
 * The Poseidon2 permutation for the given instantiation.
 *
 * Follows the reference implementation: an external linear layer, half the full
 * rounds, the partial rounds, then the remaining full rounds.
 */
export function permutation(params: Poseidon2Params, input: bigint[]): bigint[] {
  if (input.length !== params.t) {
    throw new InvalidInputError(`expected ${params.t} state elements, got ${input.length}`)
  }

  const mod = BN254_MODULUS
  const state = input.map(toField)
  matmulExternal(params, state)

  const half = params.roundsF / 2
  for (let r = 0; r < half; r++) {
    const rc = params.externalRc[r]!
    for (let i = 0; i < params.t; i++) state[i] = sbox(params, (state[i]! + rc[i]!) % mod)
    matmulExternal(params, state)
  }

  for (let r = 0; r < params.roundsP; r++) {
    state[0] = sbox(params, (state[0]! + params.internalRc[r]!) % mod)
    matmulInternal(params, state)
  }

  for (let r = half; r < params.roundsF; r++) {
    const rc = params.externalRc[r]!
    for (let i = 0; i < params.t; i++) state[i] = sbox(params, (state[i]! + rc[i]!) % mod)
    matmulExternal(params, state)
  }

  return state
}

/** The Noir `poseidon2::bn254::permutation::t3` permutation */
export function permutationT3(input: [bigint, bigint, bigint]): [bigint, bigint, bigint] {
  return permutation(POSEIDON2_BN254_T3, input) as [bigint, bigint, bigint]
}

/** The Noir `poseidon2::bn254::permutation::t8` permutation */
export function permutationT8(input: bigint[]): bigint[] {
  return permutation(POSEIDON2_BN254_T8, input)
}

/** One AVM `poseidon2 BN254t2` Merkle-Damgard compression step: `pi(left, right)[1] + right` */
export function avmCompress(left: bigint, right: bigint): bigint {
  const state = permutation(POSEIDON2_BN254_T2_AVM, [left, right])
  return (state[1]! + right) % BN254_MODULUS
}

/**
 * The AVM `poseidon2 BN254t2` hash of two field elements.
 *
 * The opcode consumes one 32-byte block per compression starting from a zero
 * IV, so a 64-byte input is two compression steps. This is exactly the Merkle
 * node hash the contract and the pool circuits use.
 */
export function avmPoseidon2Hash(left: bigint, right: bigint): bigint {
  return avmCompress(avmCompress(0n, left), right)
}
