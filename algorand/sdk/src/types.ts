import type { CompiledCircuit } from '@noir-lang/noir_js'

/** A BN254 field element, as canonical 0x-prefixed hex */
export type Field = `0x${string}`

/** An unsigned 64-bit integer */
export type U64 = bigint

/** The circuits bundled with this package */
export type CircuitName = 'deposit' | 'spend_2x2' | 'withdraw'

/** A compiled Noir circuit and its bb 6.0.0 `evm`-target verification key */
export type CircuitArtifact = {
  name: string
  artifact: CompiledCircuit
  vk: Uint8Array
}

/** A proof and the public inputs it was generated for */
export type Proof = {
  /** The proof bytes, as written by `bb prove` */
  proof: Uint8Array
  /** The public inputs as concatenated 32-byte big-endian field elements, excluding the pairing point limbs */
  publicInputs: Uint8Array
}

/** A Merkle path: `MERKLE_DEPTH` field elements */
export type MerklePath = Field[]

export type DepositInputs = {
  outOwnerHash: Field
  outAmount: U64
  outBlinding: Field
  outOwnerChainAddress: Field
  utxoLeaf: Field
  depositAmount: U64
}

export type Spend2x2Inputs = {
  inOwnerSecretPreimage: [Field, Field]
  inAmount: [U64, U64]
  inBlinding: [Field, Field]
  inPath: [MerklePath, MerklePath]
  inLeafIndex: [Field, Field]
  outOwnerHash: [Field, Field]
  outAmount: [U64, U64]
  outBlinding: [Field, Field]
  outOwnerChainAddress: [Field, Field]
  utxoRoots: [Field, Field]
  nullifiers: [Field, Field]
  utxoLeaves: [Field, Field]
  fee: U64
  ownerChainAddress: Field
}

export type WithdrawInputs = {
  inOwnerSecretPreimage: [Field, Field]
  inAmount: [U64, U64]
  inBlinding: [Field, Field]
  inPath: [MerklePath, MerklePath]
  inLeafIndex: [Field, Field]
  outOwnerHash: Field
  outAmount: U64
  outBlinding: Field
  outOwnerChainAddress: Field
  utxoRoots: [Field, Field]
  nullifiers: [Field, Field]
  utxoLeaf: Field
  withdrawRecipient: [U64, U64, U64, U64]
  withdrawAmount: U64
  fee: U64
  ownerChainAddress: Field
}
