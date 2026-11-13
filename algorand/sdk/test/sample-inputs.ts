import fs from 'node:fs'
import path from 'node:path'
import { parseProverToml } from '../scripts/prover-toml.js'
import type { DepositInputs, Field, Spend2x2Inputs, U64, WithdrawInputs } from '../src/index.js'

const circuitDir = path.join(import.meta.dirname, '..', '..', '..', 'circuit')

function toml(name: string): Record<string, unknown> {
  const text = fs.readFileSync(path.join(circuitDir, name, 'Prover.toml'), 'utf-8')
  return parseProverToml(text)
}

function asField(value: unknown): Field {
  if (typeof value === 'string') {
    if (value.startsWith('0x')) return value as Field
    if (/^-?\d+$/.test(value)) return `0x${BigInt(value).toString(16)}`
    throw new Error(`expected a hex field, got ${value}`)
  }
  if (typeof value === 'number' || typeof value === 'bigint') return `0x${BigInt(value).toString(16)}`
  throw new Error(`expected a field, got ${String(value)}`)
}

function asU64(value: unknown): U64 {
  if (typeof value === 'number' || typeof value === 'string' || typeof value === 'bigint') return BigInt(value)
  throw new Error(`expected a u64, got ${String(value)}`)
}

function fields(value: unknown): Field[] {
  if (!Array.isArray(value)) throw new Error('expected an array of fields')
  return value.map(asField)
}

function u64s(value: unknown): U64[] {
  if (!Array.isArray(value)) throw new Error('expected an array of u64s')
  return value.map(asU64)
}

export function depositInputs(): DepositInputs {
  const input = toml('deposit')
  return {
    outOwnerHash: asField(input.out_owner_hash),
    outAmount: asU64(input.out_amount),
    outBlinding: asField(input.out_blinding),
    outOwnerChainAddress: asField(input.out_owner_chain_address),
    utxoLeaf: asField(input.utxo_leaf),
    depositAmount: asU64(input.deposit_amount),
  }
}

export function spend2x2Inputs(): Spend2x2Inputs {
  const input = toml('spend_2x2')
  const paths = input.in_path
  if (!Array.isArray(paths)) throw new Error('expected in_path')
  return {
    inOwnerSecretPreimage: fields(input.in_owner_secret_preimage) as [Field, Field],
    inAmount: u64s(input.in_amount) as [U64, U64],
    inBlinding: fields(input.in_blinding) as [Field, Field],
    inPath: paths.map(fields) as [Field[], Field[]],
    inLeafIndex: fields(input.in_leaf_index) as [Field, Field],
    outOwnerHash: fields(input.out_owner_hash) as [Field, Field],
    outAmount: u64s(input.out_amount) as [U64, U64],
    outBlinding: fields(input.out_blinding) as [Field, Field],
    outOwnerChainAddress: fields(input.out_owner_chain_address) as [Field, Field],
    utxoRoots: fields(input.utxo_roots) as [Field, Field],
    nullifiers: fields(input.nullifiers) as [Field, Field],
    utxoLeaves: fields(input.utxo_leaves) as [Field, Field],
    fee: asU64(input.fee),
    ownerChainAddress: asField(input.owner_chain_address),
  }
}

export function withdrawInputs(): WithdrawInputs {
  const input = toml('withdraw')
  const paths = input.in_path
  if (!Array.isArray(paths)) throw new Error('expected in_path')
  return {
    inOwnerSecretPreimage: fields(input.in_owner_secret_preimage) as [Field, Field],
    inAmount: u64s(input.in_amount) as [U64, U64],
    inBlinding: fields(input.in_blinding) as [Field, Field],
    inPath: paths.map(fields) as [Field[], Field[]],
    inLeafIndex: fields(input.in_leaf_index) as [Field, Field],
    outOwnerHash: asField(input.out_owner_hash),
    outAmount: asU64(input.out_amount),
    outBlinding: asField(input.out_blinding),
    outOwnerChainAddress: asField(input.out_owner_chain_address),
    utxoRoots: fields(input.utxo_roots) as [Field, Field],
    nullifiers: fields(input.nullifiers) as [Field, Field],
    utxoLeaf: asField(input.utxo_leaf),
    withdrawRecipient: u64s(input.withdraw_recipient) as [U64, U64, U64, U64],
    withdrawAmount: asU64(input.withdraw_amount),
    fee: asU64(input.fee),
    ownerChainAddress: asField(input.owner_chain_address),
  }
}
