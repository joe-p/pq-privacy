import { InvalidInputError } from './errors.js'
import type { DepositInputs, Field, Spend2x2Inputs, U64, WithdrawInputs } from './types.js'

const MAX_U64 = (1n << 64n) - 1n

function u64(value: unknown, name: string): string {
  if (typeof value === 'bigint') {
    if (value < 0n || value > MAX_U64) throw new InvalidInputError(`${name} is not a u64: ${value}`)
    return value.toString()
  }
  // Tolerate the number/string forms used by Prover.toml, so tools can pass raw TOML.
  if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) return value.toString()
  if (typeof value === 'string' && /^\d+$/.test(value)) return value
  throw new InvalidInputError(`${name} is not a u64: ${String(value)}`)
}

function field(value: unknown, name: string): Field {
  if (typeof value !== 'string' || !/^0x[0-9a-fA-F]+$/.test(value)) {
    throw new InvalidInputError(`${name} is not a 0x-prefixed field element: ${String(value)}`)
  }
  return value as Field
}

/**
 * Map the typed camelCase inputs to the circuits' snake_case Noir arguments.
 *
 * Inputs that are already snake_case (for example, parsed from a `Prover.toml`)
 * pass through unchanged, which keeps the generic prove path usable for custom
 * circuits.
 */
export function toNoirInputs(name: string, inputs: Record<string, unknown>): Record<string, unknown> {
  switch (name) {
    case 'deposit': {
      if (!('outOwnerHash' in inputs)) return inputs
      const args = inputs as unknown as DepositInputs
      return {
        out_owner_hash: field(args.outOwnerHash, 'outOwnerHash'),
        out_amount: u64(args.outAmount, 'outAmount'),
        out_blinding: field(args.outBlinding, 'outBlinding'),
        out_owner_chain_address: field(args.outOwnerChainAddress, 'outOwnerChainAddress'),
        utxo_leaf: field(args.utxoLeaf, 'utxoLeaf'),
        deposit_amount: u64(args.depositAmount, 'depositAmount'),
      }
    }
    case 'spend_2x2': {
      if (!('inOwnerSecretPreimage' in inputs)) return inputs
      const args = inputs as unknown as Spend2x2Inputs
      return {
        in_owner_secret_preimage: args.inOwnerSecretPreimage.map((value, i) => field(value, `inOwnerSecretPreimage[${i}]`)),
        in_amount: args.inAmount.map((value, i) => u64(value, `inAmount[${i}]`)),
        in_blinding: args.inBlinding.map((value, i) => field(value, `inBlinding[${i}]`)),
        in_path: args.inPath.map((path, i) => path.map((value, j) => field(value, `inPath[${i}][${j}]`))),
        in_leaf_index: args.inLeafIndex.map((value, i) => field(value, `inLeafIndex[${i}]`)),
        out_owner_hash: args.outOwnerHash.map((value, i) => field(value, `outOwnerHash[${i}]`)),
        out_amount: args.outAmount.map((value, i) => u64(value, `outAmount[${i}]`)),
        out_blinding: args.outBlinding.map((value, i) => field(value, `outBlinding[${i}]`)),
        out_owner_chain_address: args.outOwnerChainAddress.map((value, i) =>
          field(value, `outOwnerChainAddress[${i}]`),
        ),
        utxo_roots: args.utxoRoots.map((value, i) => field(value, `utxoRoots[${i}]`)),
        nullifiers: args.nullifiers.map((value, i) => field(value, `nullifiers[${i}]`)),
        utxo_leaves: args.utxoLeaves.map((value, i) => field(value, `utxoLeaves[${i}]`)),
        fee: u64(args.fee, 'fee'),
        owner_chain_address: field(args.ownerChainAddress, 'ownerChainAddress'),
      }
    }
    case 'withdraw': {
      if (!('inOwnerSecretPreimage' in inputs)) return inputs
      const args = inputs as unknown as WithdrawInputs
      return {
        in_owner_secret_preimage: args.inOwnerSecretPreimage.map((value, i) => field(value, `inOwnerSecretPreimage[${i}]`)),
        in_amount: args.inAmount.map((value, i) => u64(value, `inAmount[${i}]`)),
        in_blinding: args.inBlinding.map((value, i) => field(value, `inBlinding[${i}]`)),
        in_path: args.inPath.map((path, i) => path.map((value, j) => field(value, `inPath[${i}][${j}]`))),
        in_leaf_index: args.inLeafIndex.map((value, i) => field(value, `inLeafIndex[${i}]`)),
        out_owner_hash: field(args.outOwnerHash, 'outOwnerHash'),
        out_amount: u64(args.outAmount, 'outAmount'),
        out_blinding: field(args.outBlinding, 'outBlinding'),
        out_owner_chain_address: field(args.outOwnerChainAddress, 'outOwnerChainAddress'),
        utxo_roots: args.utxoRoots.map((value, i) => field(value, `utxoRoots[${i}]`)),
        nullifiers: args.nullifiers.map((value, i) => field(value, `nullifiers[${i}]`)),
        utxo_leaf: field(args.utxoLeaf, 'utxoLeaf'),
        withdraw_recipient: args.withdrawRecipient.map((value, i) => u64(value, `withdrawRecipient[${i}]`)),
        withdraw_amount: u64(args.withdrawAmount, 'withdrawAmount'),
        fee: u64(args.fee, 'fee'),
        owner_chain_address: field(args.ownerChainAddress, 'ownerChainAddress'),
      }
    }
    default:
      return inputs
  }
}

export type { Field, U64 }
