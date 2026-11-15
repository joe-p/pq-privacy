import type { ComposerSender, TransactionComposer } from '@algosdk/future'
import type { Address, Algodv2 } from 'algosdk'
import type { VerifierTeal, VerifyGroupPlan } from 'algorand-ultrahonk'
import { UltraHonkVerifier } from 'algorand-ultrahonk'
import { PublicInputsLengthError } from './errors.js'
import { checkVerificationKey, publicInputCountFromVerificationKey } from './vk.js'

export type BuildVerificationGroupOptions = {
  /** The algod client used to assemble the verifier's programs */
  algod: Algodv2
  /** The bb 6.0.0 `evm`-target verification key for the proof's circuit */
  verificationKey: Uint8Array
  /** The proof bytes */
  proof: Uint8Array
  /** The public inputs as concatenated 32-byte big-endian field elements */
  publicInputs: Uint8Array
  /** The account paying the group's fees */
  feePayer: ComposerSender
  /** Proof chunk size, for testing malformed groups */
  chunkSize?: number
  /** The verifier transaction's fee, for testing malformed groups */
  verifierFee?: bigint
  /** TEAL sources to use instead of the programs bundled with algorand-ultrahonk */
  teal?: VerifierTeal
  /**
   * Check the verification key and public-input length before building the
   * group. Defaults to true. Set to false when the caller wants the on-chain
   * verifier to decide, for example to test a deliberately wrong key.
   */
  validate?: boolean
}

export type VerificationGroup = {
  /** The verifier group: proof-chunk donors, the verifier transaction, and the fee payer */
  group: TransactionComposer
  /** The HonkVerifier logic sig address that sends a transaction in every verifying group */
  verifierAddress: Address
  /** The number of transactions the group needs */
  plan: VerifyGroupPlan
  /** The verifier assert's message for a rejected group, if the error came from the verifier */
  rejectionReason(error: Error): string | undefined
}

/**
 * Build the transaction group that verifies a proof on Algorand.
 *
 * The caller appends their application calls to `group` and decides whether to
 * execute or simulate it. Run the group and inspect `rejectionReason` to tell a
 * rejected proof from an infrastructure failure.
 */
export async function buildVerificationGroup(
  options: BuildVerificationGroupOptions,
): Promise<VerificationGroup> {
  if (options.validate !== false) {
    checkVerificationKey(options.verificationKey)
    const expected = publicInputCountFromVerificationKey(options.verificationKey)
    if (options.publicInputs.length !== expected * 32) {
      throw new PublicInputsLengthError(
        `public inputs are ${options.publicInputs.length} bytes, but the verification key declares ${expected} field elements`,
      )
    }
  }

  const verifier = await UltraHonkVerifier.compile(options.algod, options.verificationKey, options.teal)
  const group = verifier.verifyProof({
    proof: options.proof,
    publicInputs: options.publicInputs,
    feePayer: options.feePayer,
    chunkSize: options.chunkSize,
    verifierFee: options.verifierFee,
  })

  return {
    group,
    verifierAddress: verifier.address,
    plan: verifier.plan(options.proof.length, options.chunkSize),
    rejectionReason: (error) => verifier.rejectionReason(error),
  }
}
