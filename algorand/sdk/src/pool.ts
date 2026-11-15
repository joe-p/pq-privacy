import { BN254_MODULUS, avmPoseidon2Hash, fieldFromHex, fieldToHex, permutationT3, permutationT8, toField } from './poseidon2.js'
import { InvalidInputError } from './errors.js'
import type { CircuitName, DepositInputs, Field, MerklePath, Spend2x2Inputs, U64, WithdrawInputs } from './types.js'

/** The pool's Merkle tree depth, mirrored from `circuit/pool/src/merkle.nr` */
export const MERKLE_DEPTH = 20

/** Domain separators, mirrored from `circuit/pool/src/note.nr` */
export const DOMAIN_OWNER = 1n
export const DOMAIN_NOTE = 2n
export const DOMAIN_NULLIFIER = 3n

/**
 * A note, as its owner holds it.
 *
 * `ownerChainAddress` is the Algorand address that may spend the note, encoded
 * modulo the BN254 modulus. It stays private until the note is spent, when the
 * circuit reveals it as a public input.
 */
export type PoolNote = {
  /** High entropy secret; only its hash (the owner hash) is committed */
  ownerSecretPreimage: Field
  /** Note value in microalgos */
  amount: U64
  /** High entropy blinding factor */
  blinding: Field
  /** The Algorand address authorized to spend the note, as a field element */
  ownerChainAddress: Field
}

/** A note plus its position in the tree: what an input of a spend or withdrawal needs */
export type NoteWithIndex = {
  note: PoolNote
  leafIndex: number
}

function asField(value: Field | bigint | number | string): bigint {
  if (typeof value === 'bigint') return toField(value)
  if (typeof value === 'number') return toField(BigInt(value))
  return fieldFromHex(value)
}

/** The owner hash committed into a note: `H(DOMAIN_OWNER, preimage, 0)[0]` */
export function ownerHash(ownerSecretPreimage: Field | bigint): Field {
  return fieldToHex(permutationT3([DOMAIN_OWNER, asField(ownerSecretPreimage), 0n])[0])
}

/**
 * The note commitment stored at a Merkle leaf.
 *
 * `H(DOMAIN_NOTE, ownerHash, amount, blinding, ownerChainAddress, 0, 0, 0)[0]`
 * using the width-8 permutation, because the Noir `poseidon2` package exposes no
 * width-5 permutation.
 */
export function noteCommitment(note: PoolNote): Field {
  const owner = asField(ownerHash(note.ownerSecretPreimage))
  const state = permutationT8([
    DOMAIN_NOTE,
    owner,
    toField(note.amount),
    asField(note.blinding),
    asField(note.ownerChainAddress),
    0n,
    0n,
    0n,
  ])
  return fieldToHex(state[0]!)
}

/** The nullifier of a note, published when the note is spent: `H(DOMAIN_NULLIFIER, preimage, leaf)[0]` */
export function noteNullifier(note: PoolNote, leaf: Field | bigint): Field {
  const state = permutationT3([DOMAIN_NULLIFIER, asField(note.ownerSecretPreimage), asField(leaf)])
  return fieldToHex(state[0]!)
}

/** The contract's Merkle node hash: the AVM `poseidon2 BN254t2` hash of the pair */
export function merkleNode(left: Field | bigint, right: Field | bigint): Field {
  return fieldToHex(avmPoseidon2Hash(asField(left), asField(right)))
}

/**
 * The AVM zero-subtree roots: `zeroSubtreeRoots()[i]` is the root of an empty
 * subtree of height `i`, matching the contract's `zeroHashes` box.
 */
export function zeroSubtreeRoots(): Field[] {
  const roots: Field[] = [fieldToHex(0n)]
  for (let i = 1; i < MERKLE_DEPTH; i++) roots.push(merkleNode(roots[i - 1]!, roots[i - 1]!))
  return roots
}

/** The root of an empty depth-20 tree, which is what `bootstrap` stores */
export function emptyRoot(): Field {
  const roots = zeroSubtreeRoots()
  return merkleNode(roots[MERKLE_DEPTH - 1]!, roots[MERKLE_DEPTH - 1]!)
}

const ZERO_ROOTS = zeroSubtreeRoots()

/**
 * The Merkle levels of a leaf list.
 *
 * `levels[0]` is the leaf list; each following level halves the length, filling
 * missing children with the zero-subtree root for that height.
 */
export function merkleLevels(leaves: (Field | bigint)[]): Field[][] {
  const levels: Field[][] = [leaves.map((leaf) => fieldToHex(asField(leaf)))]
  for (let level = 0; level < MERKLE_DEPTH; level++) {
    const current = levels[level]!
    const zeros = ZERO_ROOTS[level]!
    const next: Field[] = []
    for (let index = 0; index < Math.ceil(current.length / 2); index++) {
      const left = current[2 * index] ?? zeros
      const right = current[2 * index + 1] ?? zeros
      next.push(merkleNode(left, right))
    }
    levels.push(next)
  }
  return levels
}

/** The authentication path for `leafIndex`, level 0 first */
export function merklePath(levels: Field[][], leafIndex: number): MerklePath {
  const path: Field[] = []
  let index = leafIndex
  for (let level = 0; level < MERKLE_DEPTH; level++) {
    const sibling = levels[level]![index ^ 1] ?? ZERO_ROOTS[level]!
    path.push(sibling)
    index >>= 1
  }
  return path
}

/** Recompute a root from a leaf, its path and its index, as the circuit does */
export function rootFromPath(leaf: Field | bigint, path: MerklePath, leafIndex: number): Field {
  let current = fieldToHex(asField(leaf))
  let index = leafIndex
  for (let level = 0; level < MERKLE_DEPTH; level++) {
    const sibling = path[level]!
    current = index & 1 ? merkleNode(sibling, current) : merkleNode(current, sibling)
    index >>= 1
  }
  return current
}

/** The root of a leaf list's tree */
export function merkleRoot(levels: Field[][]): Field {
  return levels[MERKLE_DEPTH]![0] ?? emptyRoot()
}

/**
 * The circuit's encoding of a 32-byte Algorand address.
 *
 * The address does not fit in a field element, so the bytes are read as a
 * big-endian integer and reduced modulo the BN254 modulus. This is exactly what
 * the contract computes from a transaction sender.
 */
export function addressField(address: Uint8Array | string): Field {
  let bytes: Uint8Array
  if (typeof address === 'string') {
    const hex = address.startsWith('0x') ? address.slice(2) : address
    bytes = Uint8Array.from(Buffer.from(hex, 'hex'))
  } else {
    bytes = address
  }
  if (bytes.length !== 32) {
    throw new InvalidInputError(`an Algorand address is 32 bytes, got ${bytes.length}`)
  }
  return fieldToHex(BigInt(`0x${Buffer.from(bytes).toString('hex')}`) % BN254_MODULUS)
}

/** Split a 32-byte address into the four big-endian u64 limbs the withdraw circuit reveals */
export function addressLimbs(address: Uint8Array | string): [U64, U64, U64, U64] {
  const bytes = typeof address === 'string' ? Uint8Array.from(Buffer.from(address.replace(/^0x/, ''), 'hex')) : address
  if (bytes.length !== 32) {
    throw new InvalidInputError(`an Algorand address is 32 bytes, got ${bytes.length}`)
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  return [view.getBigUint64(0), view.getBigUint64(8), view.getBigUint64(16), view.getBigUint64(24)]
}

/**
 * The public inputs each circuit commits to, in the order the circuit declares
 * them.
 *
 * The pool's stage call reads them straight out of the verifier transaction's
 * note, so this layout is a protocol detail: changing a circuit's `pub`
 * arguments changes it. `encodePublicInputs` is the mirror image of the
 * contract's parsing.
 */
export type PublicInputs = {
  deposit: {
    utxoLeaf: Field
    depositAmount: U64
  }
  spend_2x2: {
    utxoRoots: [Field, Field]
    nullifiers: [Field, Field]
    utxoLeaves: [Field, Field]
    fee: U64
    ownerChainAddress: Field
  }
  withdraw: {
    utxoRoots: [Field, Field]
    nullifiers: [Field, Field]
    utxoLeaf: Field
    withdrawRecipient: [U64, U64, U64, U64]
    withdrawAmount: U64
    fee: U64
    ownerChainAddress: Field
  }
}

function fieldElement(value: Field | bigint | U64): Uint8Array {
  const big = typeof value === 'bigint' ? value : typeof value === 'number' ? BigInt(value) : asField(value)
  if (big < 0n || big >= 1n << 256n) {
    throw new InvalidInputError(`value does not fit in a 32-byte field element: ${big}`)
  }
  return Uint8Array.from(Buffer.from(big.toString(16).padStart(64, '0'), 'hex'))
}

function concat(elements: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(elements.length * 32)
  elements.forEach((value, index) => out.set(value, index * 32))
  return out
}

/** Encode a circuit's public inputs as the 32-byte field elements the verifier expects */
export function encodePublicInputs<C extends CircuitName>(name: C, inputs: PublicInputs[C]): Uint8Array {
  switch (name) {
    case 'deposit': {
      const values = inputs as PublicInputs['deposit']
      return concat([fieldElement(values.utxoLeaf), fieldElement(values.depositAmount)])
    }
    case 'spend_2x2': {
      const values = inputs as PublicInputs['spend_2x2']
      return concat([
        ...values.utxoRoots.map(fieldElement),
        ...values.nullifiers.map(fieldElement),
        ...values.utxoLeaves.map(fieldElement),
        fieldElement(values.fee),
        fieldElement(values.ownerChainAddress),
      ])
    }
    case 'withdraw': {
      const values = inputs as PublicInputs['withdraw']
      return concat([
        ...values.utxoRoots.map(fieldElement),
        ...values.nullifiers.map(fieldElement),
        fieldElement(values.utxoLeaf),
        ...values.withdrawRecipient.map(fieldElement),
        fieldElement(values.withdrawAmount),
        fieldElement(values.fee),
        fieldElement(values.ownerChainAddress),
      ])
    }
    default:
      throw new InvalidInputError(`no public input layout for circuit ${String(name)}`)
  }
}

function fieldElementAt(bytes: Uint8Array, index: number): bigint {
  return BigInt(`0x${Buffer.from(bytes.subarray(index * 32, (index + 1) * 32)).toString('hex')}`)
}

function fieldAt(bytes: Uint8Array, index: number): Field {
  return `0x${fieldElementAt(bytes, index).toString(16).padStart(64, '0')}`
}

/** Decode the field elements of a verifier note back into the circuit's public inputs */
export function decodePublicInputs<C extends CircuitName>(name: C, bytes: Uint8Array): PublicInputs[C] {
  const elementCount = bytes.length / 32
  if (!Number.isInteger(elementCount)) {
    throw new InvalidInputError(`public inputs are a whole number of 32-byte field elements`)
  }

  const expect = (count: number) => {
    if (elementCount !== count) {
      throw new InvalidInputError(`${name} public inputs are ${count} field elements, got ${elementCount}`)
    }
  }
  const fields = (from: number, count: number) => Array.from({ length: count }, (_, i) => fieldAt(bytes, from + i))

  switch (name) {
    case 'deposit': {
      expect(2)
      return { utxoLeaf: fieldAt(bytes, 0), depositAmount: fieldElementAt(bytes, 1) } as PublicInputs[C]
    }
    case 'spend_2x2': {
      expect(8)
      return {
        utxoRoots: fields(0, 2) as [Field, Field],
        nullifiers: fields(2, 2) as [Field, Field],
        utxoLeaves: fields(4, 2) as [Field, Field],
        fee: fieldElementAt(bytes, 6),
        ownerChainAddress: fieldAt(bytes, 7),
      } as PublicInputs[C]
    }
    case 'withdraw': {
      expect(12)
      return {
        utxoRoots: fields(0, 2) as [Field, Field],
        nullifiers: fields(2, 2) as [Field, Field],
        utxoLeaf: fieldAt(bytes, 4),
        withdrawRecipient: [
          fieldElementAt(bytes, 5),
          fieldElementAt(bytes, 6),
          fieldElementAt(bytes, 7),
          fieldElementAt(bytes, 8),
        ] as [
          U64,
          U64,
          U64,
          U64,
        ],
        withdrawAmount: fieldElementAt(bytes, 9),
        fee: fieldElementAt(bytes, 10),
        ownerChainAddress: fieldAt(bytes, 11),
      } as PublicInputs[C]
    }
    default:
      throw new InvalidInputError(`no public input layout for circuit ${String(name)}`)
  }
}

/**
 * A local mirror of the contract's leaf list, used to build witnesses.
 *
 * It tracks a single tree: epoch rotation is not modelled, which is fine for
 * pools that stay within one 2^20-leaf epoch.
 */
export class PoolTree {
  private readonly leaves: Field[] = []

  constructor(leaves: (Field | bigint)[] = []) {
    for (const leaf of leaves) this.leaves.push(fieldToHex(asField(leaf)))
  }

  /** The leaves in append order */
  get leafList(): readonly Field[] {
    return this.leaves
  }

  /** The number of leaves, which is also the index the next append will use */
  get size(): number {
    return this.leaves.length
  }

  /** The current root */
  get root(): Field {
    return merkleRoot(this.levels())
  }

  /** The Merkle levels of the current leaf list */
  levels(): Field[][] {
    return merkleLevels(this.leaves)
  }

  /** Append a leaf and return its index */
  append(leaf: Field | bigint): number {
    this.leaves.push(fieldToHex(asField(leaf)))
    return this.leaves.length - 1
  }

  /** The authentication path for a leaf index */
  path(leafIndex: number): MerklePath {
    return merklePath(this.levels(), leafIndex)
  }
}

function assertSharedOwnerChainAddress(inputs: NoteWithIndex[]): Field {
  const [first, ...rest] = inputs
  if (first === undefined) throw new InvalidInputError('at least one input note is required')
  for (const input of rest) {
    if (asField(input.note.ownerChainAddress) !== asField(first.note.ownerChainAddress)) {
      throw new InvalidInputError('all input notes of a spend must share one owner chain address')
    }
  }
  return first.note.ownerChainAddress
}

/** Build a deposit witness: one output note whose commitment the contract appends */
export function buildDepositInputs(options: { note: PoolNote }): DepositInputs {
  return {
    outOwnerHash: ownerHash(options.note.ownerSecretPreimage),
    outAmount: options.note.amount,
    outBlinding: options.note.blinding,
    outOwnerChainAddress: options.note.ownerChainAddress,
    utxoLeaf: noteCommitment(options.note),
    depositAmount: options.note.amount,
  }
}

/**
 * Build a 2-in / 2-out spend witness against a local tree.
 *
 * The caller is responsible for the value balance:
 * `sum(inputs) == sum(outputs) + fee`.
 */
export function buildSpend2x2Inputs(options: {
  inputs: [NoteWithIndex, NoteWithIndex]
  tree: PoolTree
  outputs: [PoolNote, PoolNote]
  fee: U64
}): Spend2x2Inputs {
  const { inputs, tree, outputs, fee } = options
  const ownerChainAddress = assertSharedOwnerChainAddress(inputs)
  const leaves = inputs.map(({ note }) => noteCommitment(note))
  const paths = inputs.map(({ leafIndex }) => tree.path(leafIndex))

  return {
    inOwnerSecretPreimage: inputs.map(({ note }) => note.ownerSecretPreimage) as [Field, Field],
    inAmount: inputs.map(({ note }) => note.amount) as [U64, U64],
    inBlinding: inputs.map(({ note }) => note.blinding) as [Field, Field],
    inPath: paths as [MerklePath, MerklePath],
    inLeafIndex: inputs.map(({ leafIndex }) => `0x${leafIndex.toString(16)}`) as [Field, Field],
    outOwnerHash: outputs.map((note) => ownerHash(note.ownerSecretPreimage)) as [Field, Field],
    outAmount: outputs.map((note) => note.amount) as [U64, U64],
    outBlinding: outputs.map((note) => note.blinding) as [Field, Field],
    outOwnerChainAddress: outputs.map((note) => note.ownerChainAddress) as [Field, Field],
    utxoRoots: leaves.map((leaf, index) =>
      rootFromPath(leaf, paths[index]!, inputs[index]!.leafIndex),
    ) as [Field, Field],
    nullifiers: leaves.map((leaf, index) => noteNullifier(inputs[index]!.note, leaf)) as [Field, Field],
    utxoLeaves: outputs.map((note) => noteCommitment(note)) as [Field, Field],
    fee,
    ownerChainAddress,
  }
}

/**
 * Build a 2-in / 1-out withdrawal witness against a local tree.
 *
 * The caller is responsible for the value balance:
 * `sum(inputs) == change + withdrawAmount + fee`.
 */
export function buildWithdrawInputs(options: {
  inputs: [NoteWithIndex, NoteWithIndex]
  tree: PoolTree
  change: PoolNote
  withdrawRecipient: Uint8Array | string
  withdrawAmount: U64
  fee: U64
}): WithdrawInputs {
  const { inputs, tree, change, withdrawRecipient, withdrawAmount, fee } = options
  const ownerChainAddress = assertSharedOwnerChainAddress(inputs)
  const leaves = inputs.map(({ note }) => noteCommitment(note))
  const paths = inputs.map(({ leafIndex }) => tree.path(leafIndex))

  return {
    inOwnerSecretPreimage: inputs.map(({ note }) => note.ownerSecretPreimage) as [Field, Field],
    inAmount: inputs.map(({ note }) => note.amount) as [U64, U64],
    inBlinding: inputs.map(({ note }) => note.blinding) as [Field, Field],
    inPath: paths as [MerklePath, MerklePath],
    inLeafIndex: inputs.map(({ leafIndex }) => `0x${leafIndex.toString(16)}`) as [Field, Field],
    outOwnerHash: ownerHash(change.ownerSecretPreimage),
    outAmount: change.amount,
    outBlinding: change.blinding,
    outOwnerChainAddress: change.ownerChainAddress,
    utxoRoots: leaves.map((leaf, index) =>
      rootFromPath(leaf, paths[index]!, inputs[index]!.leafIndex),
    ) as [Field, Field],
    nullifiers: leaves.map((leaf, index) => noteNullifier(inputs[index]!.note, leaf)) as [Field, Field],
    utxoLeaf: noteCommitment(change),
    withdrawRecipient: addressLimbs(withdrawRecipient),
    withdrawAmount,
    fee,
    ownerChainAddress,
  }
}
