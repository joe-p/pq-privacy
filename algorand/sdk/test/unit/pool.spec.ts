import fs from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'
import { parseProverToml } from '../../scripts/prover-toml.js'
import {
  addressField,
  addressLimbs,
  buildDepositInputs,
  buildSpend2x2Inputs,
  buildWithdrawInputs,
  decodePublicInputs,
  DOMAIN_NOTE,
  emptyRoot,
  encodePublicInputs,
  fieldToHex,
  noteCommitment,
  noteNullifier,
  ownerHash,
  permutationT8,
  PoolTree,
  rootFromPath,
  type Field,
  type PoolNote,
} from '../../src/index.js'

const circuitDir = path.join(import.meta.dirname, '..', '..', '..', '..', 'circuit')

function toml(name: string): any {
  return parseProverToml(fs.readFileSync(path.join(circuitDir, name, 'Prover.toml'), 'utf-8'))
}

const field = (value: unknown): Field => fieldToHex(BigInt(value as bigint))

describe('note commitments', () => {
  it('reproduces the committed deposit fixture leaf from a published owner hash', () => {
    // The fixture publishes the owner hash rather than the preimage, so the t8
    // note layout is checked directly against it.
    const deposit = toml('deposit')
    const leaf = permutationT8([
      DOMAIN_NOTE,
      BigInt(deposit.out_owner_hash),
      BigInt(deposit.out_amount),
      BigInt(deposit.out_blinding),
      BigInt(deposit.out_owner_chain_address),
      0n,
      0n,
      0n,
    ])[0]
    expect(fieldToHex(leaf!)).toBe(String(deposit.utxo_leaf))
  })

  it('reproduces the fixture leaves, nullifiers and Merkle roots', () => {
    const spend = toml('spend_2x2')
    for (const index of [0, 1]) {
      const note: PoolNote = {
        ownerSecretPreimage: field(spend.in_owner_secret_preimage[index]),
        amount: BigInt(spend.in_amount[index]),
        blinding: field(spend.in_blinding[index]),
        ownerChainAddress: field(spend.owner_chain_address),
      }
      const leaf = noteCommitment(note)
      const path = (spend.in_path[index] as unknown[]).map(field)
      expect(rootFromPath(leaf, path, Number(spend.in_leaf_index[index]))).toBe(field(spend.utxo_roots[index]))
      expect(noteNullifier(note, leaf)).toBe(field(spend.nullifiers[index]))
    }

    // The withdrawal reuses the same inputs, so its roots and nullifiers match.
    const withdraw = toml('withdraw')
    expect(withdraw.utxo_roots).toEqual(spend.utxo_roots)
    expect(withdraw.nullifiers).toEqual(spend.nullifiers)
  })
})

describe('public input note', () => {
  it('encodes spend public inputs as 8 field elements in declaration order', () => {
    const spend = toml('spend_2x2')
    const values = {
      utxoRoots: [field(spend.utxo_roots[0]), field(spend.utxo_roots[1])] as [Field, Field],
      nullifiers: [field(spend.nullifiers[0]), field(spend.nullifiers[1])] as [Field, Field],
      utxoLeaves: [field(spend.utxo_leaves[0]), field(spend.utxo_leaves[1])] as [Field, Field],
      fee: BigInt(spend.fee),
      ownerChainAddress: field(spend.owner_chain_address),
    }
    const note = encodePublicInputs('spend_2x2', values)
    expect(note.length).toBe(8 * 32)
    expect(decodePublicInputs('spend_2x2', note)).toEqual(values)
  })

  it('encodes deposit and withdraw public inputs', () => {
    const deposit = { utxoLeaf: field(1), depositAmount: 25n }
    expect(encodePublicInputs('deposit', deposit).length).toBe(2 * 32)
    expect(decodePublicInputs('deposit', encodePublicInputs('deposit', deposit))).toEqual(deposit)

    const withdraw = {
      utxoRoots: [field(1), field(2)] as [Field, Field],
      nullifiers: [field(3), field(4)] as [Field, Field],
      utxoLeaf: field(5),
      withdrawRecipient: [1n, 2n, 3n, 4n] as [bigint, bigint, bigint, bigint],
      withdrawAmount: 99n,
      fee: 7n,
      ownerChainAddress: field(8),
    }
    const bytes = encodePublicInputs('withdraw', withdraw)
    expect(bytes.length).toBe(12 * 32)
    expect(decodePublicInputs('withdraw', bytes)).toEqual(withdraw)
  })

  it('rejects notes of the wrong length', () => {
    expect(() => decodePublicInputs('spend_2x2', new Uint8Array(64))).toThrow()
  })
})

describe('address encoding', () => {
  const bytes = Uint8Array.from({ length: 32 }, (_, index) => index + 1)

  it('reduces the address bytes modulo the BN254 modulus', () => {
    expect(addressField(bytes)).toBe(field(BigInt(`0x${Buffer.from(bytes).toString('hex')}`) % 21888242871839275222246405745257275088548364400416034343698204186575808495617n))
  })

  it('splits the address into big-endian u64 limbs', () => {
    expect(addressLimbs(bytes)).toEqual([
      0x0102030405060708n,
      0x090a0b0c0d0e0f10n,
      0x1112131415161718n,
      0x191a1b1c1d1e1f20n,
    ])
  })

  it('rejects non-address inputs', () => {
    expect(() => addressField(new Uint8Array(31))).toThrow()
    expect(() => addressLimbs(new Uint8Array(33))).toThrow()
  })
})

describe('witness composers', () => {
  const tree = new PoolTree()
  const owner = `0x${'11'.repeat(32)}` as Field
  const note = (preimage: bigint, amount: bigint, blinding: bigint, chainAddress = owner): PoolNote => ({
    ownerSecretPreimage: fieldToHex(preimage),
    amount,
    blinding: fieldToHex(blinding),
    ownerChainAddress: chainAddress,
  })

  const first = note(111n, 40n, 1001n)
  const second = note(222n, 60n, 1002n)
  const firstIndex = tree.append(noteCommitment(first))
  const secondIndex = tree.append(noteCommitment(second))

  it('builds a 2x2 spend that verifies against the local tree', () => {
    const outputs: [PoolNote, PoolNote] = [note(333n, 45n, 2001n), note(444n, 50n, 2002n)]
    const inputs = buildSpend2x2Inputs({
      inputs: [
        { note: first, leafIndex: firstIndex },
        { note: second, leafIndex: secondIndex },
      ],
      tree,
      outputs,
      fee: 5n,
    })

    expect(inputs.utxoRoots[0]).toBe(tree.root)
    expect(inputs.utxoRoots[1]).toBe(tree.root)
    expect(inputs.nullifiers).toEqual([
      noteNullifier(first, noteCommitment(first)),
      noteNullifier(second, noteCommitment(second)),
    ])
    expect(inputs.utxoLeaves).toEqual([noteCommitment(outputs[0]), noteCommitment(outputs[1])])
    expect(inputs.ownerChainAddress).toBe(owner)

    // The encoded note decodes back to the same public inputs
    expect(
      decodePublicInputs('spend_2x2', encodePublicInputs('spend_2x2', inputs)),
    ).toMatchObject({ fee: 5n, ownerChainAddress: owner })
  })

  it('builds a withdrawal with change and a recipient', () => {
    const change = note(555n, 30n, 3001n)
    const recipient = Uint8Array.from({ length: 32 }, (_, index) => index)
    const inputs = buildWithdrawInputs({
      inputs: [
        { note: first, leafIndex: firstIndex },
        { note: second, leafIndex: secondIndex },
      ],
      tree,
      change,
      withdrawRecipient: recipient,
      withdrawAmount: 65n,
      fee: 5n,
    })

    expect(inputs.utxoLeaf).toBe(noteCommitment(change))
    expect(inputs.withdrawRecipient).toEqual(addressLimbs(recipient))
    expect(inputs.utxoRoots[0]).toBe(tree.root)
  })

  it('rejects inputs with different owner chain addresses', () => {
    const foreign = note(222n, 60n, 1002n, `0x${'22'.repeat(32)}` as Field)
    expect(() =>
      buildSpend2x2Inputs({
        inputs: [
          { note: first, leafIndex: firstIndex },
          { note: foreign, leafIndex: secondIndex },
        ],
        tree,
        outputs: [first, second],
        fee: 0n,
      }),
    ).toThrow()
  })

  it('starts from the empty root and appends in order', () => {
    const empty = new PoolTree()
    expect(empty.root).toBe(emptyRoot())
    expect(empty.append(ownerHash(1n))).toBe(0)
    expect(empty.size).toBe(1)
  })
})
