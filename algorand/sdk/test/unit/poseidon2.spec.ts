import { describe, expect, it } from 'vitest'
import {
  avmCompress,
  avmPoseidon2Hash,
  BN254_MODULUS,
  emptyRoot,
  fieldFromHex,
  fieldToHex,
  merkleLevels,
  merkleNode,
  merklePath,
  merkleRoot,
  permutationT3,
  permutationT8,
  rootFromPath,
  toField,
  POSEIDON2_BN254_T3,
  POSEIDON2_BN254_T8,
  zeroSubtreeRoots,
} from '../../src/index.js'

const hex = (value: bigint) => `0x${value.toString(16)}`

describe('AVM poseidon2 BN254t2', () => {
  // Vectors generated with gnark-crypto's `poseidon2.NewMerkleDamgardHasher()`
  // for the same 64-byte input, mirrored from
  // circuit/pool/src/avm_poseidon2.nr.
  it('matches the gnark Merkle-Damgard vectors', () => {
    expect(avmPoseidon2Hash(0n, 0n)).toBe(
      0x170d1665efcaef5b2764d7a758c6e9d0c32283e5feb3d8056bfe016c092eba0en,
    )
    expect(avmPoseidon2Hash(1n, 2n)).toBe(
      0x09d2e656ec5144af0711a5528a3af6ebc908d9050b3455edf3b5d0218820875cn,
    )
  })

  it('hashes two elements as two compression steps from a zero IV', () => {
    // The opcode consumes one 32-byte block per compression, so a 64-byte
    // input is `compress(compress(0, left), right)`.
    const first = avmCompress(0n, 7n)
    expect(avmPoseidon2Hash(7n, 9n)).toBe(avmCompress(first, 9n))
    expect(avmPoseidon2Hash(0n, 0n)).not.toBe(avmCompress(0n, 0n))
  })
})

describe('Noir poseidon2 permutations', () => {
  it('matches the t3 known-answer test', () => {
    const [a, b, c] = permutationT3([0n, 1n, 2n])
    expect(a).toBe(5297208644449048816064511434384511824916970985131888684874823260532015509555n)
    expect(b).toBe(21816030159894113985964609355246484851575571273661473159848781012394295965040n)
    expect(c).toBe(13940986381491601233448981668101586453321811870310341844570924906201623195336n)
  })

  it('matches the t8 known-answer test', () => {
    const expected = [
      13163567864211573827878829467860137302577760599598440387954761704438999762399n,
      20455256474176316209572707628365862887207812418465031548192789068192434065861n,
      21622031586696647398529562584873094656572287904668581566093346191656615936784n,
      18320622048765136384409419776996464874987888500923344182439589703061890523284n,
      19915468795157938233689963601267136400922725821760118753901600546477081024243n,
      12383970660639123649548441396659012498414420037083153473614822644813849243474n,
      9133088157465982496917058916696585316057943251337470087079495488316110895778n,
      5020935059501715015422969097649999023750915432550677386523662686145648636517n,
    ]
    expect(permutationT8([0n, 1n, 2n, 3n, 4n, 5n, 6n, 7n])).toEqual(expected)
  })

  it('declares the reference round counts', () => {
    expect([POSEIDON2_BN254_T3.roundsF, POSEIDON2_BN254_T3.roundsP]).toEqual([8, 56])
    expect([POSEIDON2_BN254_T8.roundsF, POSEIDON2_BN254_T8.roundsP]).toEqual([8, 57])
  })

  it('reduces inputs into the field', () => {
    expect(permutationT3([0n, 1n, 2n])).toEqual(
      permutationT3([BN254_MODULUS, 1n + BN254_MODULUS, 2n]),
    )
  })
})

describe('field helpers', () => {
  it('round-trips and left-pads', () => {
    expect(fieldToHex(0x0bb9n)).toBe(`0x${'0'.repeat(60)}0bb9`)
    expect(fieldFromHex(`0x${'0'.repeat(60)}0bb9`)).toBe(0x0bb9n)
  })

  it('reduces out-of-range values into the field', () => {
    expect(toField(-1n)).toBe(BN254_MODULUS - 1n)
    expect(toField(BN254_MODULUS + 5n)).toBe(5n)
  })
})

describe('merkle tree', () => {
  it('reproduces the contract empty root', () => {
    const roots = zeroSubtreeRoots()
    expect(roots).toHaveLength(20)
    expect(roots[0]).toBe(fieldToHex(0n))
    expect(emptyRoot()).toBe(merkleNode(roots[19]!, roots[19]!))
    // A leaf-less tree's root is the empty root
    expect(merkleRoot(merkleLevels([]))).toBe(emptyRoot())
  })

  it('round-trips paths for a partial tree', () => {
    const leaves = [1n, 2n, 3n].map((value) => fieldToHex(value))
    const levels = merkleLevels(leaves)
    for (let index = 0; index < leaves.length; index++) {
      const path = merklePath(levels, index)
      expect(path).toHaveLength(20)
      expect(rootFromPath(leaves[index]!, path, index)).toBe(merkleRoot(levels))
    }
  })

  it('places sibling leaves on opposite sides', () => {
    const leaves = [fieldToHex(11n), fieldToHex(22n)]
    const levels = merkleLevels(leaves)
    expect(merklePath(levels, 0)[0]).toBe(leaves[1])
    expect(merklePath(levels, 1)[0]).toBe(leaves[0])
  })

  it('hashes with the AVM poseidon2 configuration', () => {
    expect(merkleNode(1n, 2n)).toBe(fieldToHex(avmPoseidon2Hash(1n, 2n)))
    expect(hex(fieldFromHex(merkleNode(0n, 0n)))).toBe(
      '0x170d1665efcaef5b2764d7a758c6e9d0c32283e5feb3d8056bfe016c092eba0e',
    )
  })
})
