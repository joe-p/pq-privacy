import { createHash, createPrivateKey, sign } from 'node:crypto'
import type { ComposerSender } from '@algosdk/future'
import type { Address, Algodv2 } from 'algosdk'
import {
  ABIMethod,
  base64ToBytes,
  bytesToHex,
  encodeJSON,
  LogicSigAccount,
  makeLogicSigAccountTransactionSigner,
  ProgramSourceMap,
} from 'algosdk'
import { TEE_VERIFIER_TEAL } from '../generated/TeeVerifierTeal'

/**
 * The pool's TEE verifier, as a logic signature.
 *
 * `sgx-app` verifies a ProveKit proof inside the enclave and signs the SHA-512/256
 * digest of the public statement it proves with the enclave's Ed25519 key:
 *
 * ```text
 * sha512_256(
 *   "pq-privacy/sgx-app/provekit-verify/v3"   domain tag
 *   sha256(verifier.pkv)                      32 byte digest of the circuit's key
 *   u32be public_input_count                  4 byte big-endian public-input count
 *   public inputs                             32 bytes per input
 * )
 * ```
 *
 * The note of the TEE's app call carries the signature and that digest:
 *
 * ```text
 * note = [64 byte signature][32 byte digest]
 * ```
 *
 * The `TeeVerifier` logic sig (see `contracts/tee_verifier.algo.ts`) checks the
 * signature over the digest - it never sees the public inputs - so its address
 * can be handed to `PrivacyPool.bootstrap` as one of the authorized TEE verifiers.
 * `PrivacyPool` then rebuilds the message from the staged public inputs in the
 * pending box keyed by that digest, hashes it under its own pinned
 * verifier-key digest, and refuses the call unless it matches the note.
 *
 * A pool is bootstrapped with M TEE verifiers and an N-of-M threshold. Each TEE
 * verifier submits its own apply call; the pool records one bitmap bit per
 * verifier in the pending box and commits only on the call that reaches the
 * threshold.
 */

/** The domain tag the enclave prefixes to every statement it signs (`sgx-app/src/provekit.rs::MESSAGE_DOMAIN`) */
export const TEE_ATTESTATION_DOMAIN = new TextEncoder().encode('pq-privacy/sgx-app/provekit-verify/v3')

/** The Ed25519 signature that prefixes an attestation note */
export const ED25519_SIGNATURE_SIZE = 64

/** The SHA-512/256 digest of the attested statement that follows the signature */
export const TEE_ATTESTATION_DIGEST_SIZE = 32

/** The size of one public input (a 32-byte field element) */
export const FIELD_ELEMENT_SIZE = 32

/** The size of `sha256(verifier.pkv)`: one slot of the `ALLOWED_METHODS` table */
export const VERIFIER_KEY_DIGEST_SIZE = 32

/**
 * ARC-4 signatures of the group-2 apply methods a TEE may authorize.
 *
 * The enclave only signs statements, not method calls, so each method is pinned
 * to the verifier-key digest of the circuit it expects: the logic sig only
 * allows these selectors, and the pool only accepts a digest computed under the
 * matching key. Methods without a statement - `bootstrap`, `sealEpoch` - are not
 * listed and can never be called from the logic sig.
 */
export const POOL_TEE_METHODS = {
  deposit: 'deposit(pay)void',
  spend: 'spend(txn,uint64[])void',
  withdraw: 'withdraw(txn,uint64[],address)void',
} as const

/**
 * ARC-4 signatures of the group-1 stage methods.
 *
 * Staging is permissionless and does not need a TEE signature, so these
 * selectors are not compiled into the logic sig. The pool still pins each one to
 * the same verifier-key digest as its apply method, because `stage*` computes
 * the digest the enclave will sign.
 */
export const POOL_STAGE_METHODS = {
  deposit: 'stageDeposit(txn,pay)void',
  spend: 'stageSpend(txn,pay)void',
  withdraw: 'stageWithdraw(txn,pay)void',
} as const

/** A pool circuit, keyed the same way as `POOL_TEE_METHODS` */
export type PoolCircuit = keyof typeof POOL_TEE_METHODS

/** The public-input count of each pool circuit, as the contract pins it */
export const SIGNAL_COUNTS: Record<PoolCircuit, number> = {
  deposit: 2,
  spend: 8,
  withdraw: 12,
}

/** The pending box-name prefix and value layout, mirroring `privacy_pool.algo.ts` */
const PENDING_BOX_PREFIX_SIZE = 1
const PENDING_BOX_DIGEST_SIZE = 32
const PENDING_BOX_ACTION_SIZE = 1
const PENDING_BOX_STAGER_SIZE = 32
const PENDING_BOX_REMAINING_SIZE = 8

/**
 * The MBR of one pending statement box: `2500 + 400 * (name length + value length)`.
 *
 * A pending box is named `"p" || digest` and holds
 * `[1 byte action][32 byte stager][8 byte remaining][bitmap][public inputs]`.
 * The bitmap has one bit per bootstrapped TEE verifier, so its size is
 * `ceil(teeVerifierCount / 8)` bytes. Its stager pays this amount with the stage
 * call and receives it back when the threshold is reached and the box is
 * deleted.
 */
export function pendingBoxMbr(signalCount: number, teeVerifierCount = 1): bigint {
  if (!Number.isSafeInteger(teeVerifierCount) || teeVerifierCount < 1) {
    throw new RangeError(`tee verifier count must be a positive integer, got ${teeVerifierCount}`)
  }
  const nameLength = PENDING_BOX_PREFIX_SIZE + PENDING_BOX_DIGEST_SIZE
  const bitmapSize = Math.ceil(teeVerifierCount / 8)
  const valueLength =
    PENDING_BOX_ACTION_SIZE +
    PENDING_BOX_STAGER_SIZE +
    PENDING_BOX_REMAINING_SIZE +
    bitmapSize +
    signalCount * FIELD_ELEMENT_SIZE
  return 2500n + 400n * BigInt(nameLength + valueLength)
}

/** The message whose SHA-512/256 digest the enclave signs after verifying a proof */
export function encodeTeeAttestationMessage(options: {
  /** `sha256` of the ProveKit verifier key the proof was verified against */
  verifierKeyDigest: Uint8Array
  /** The proof's public inputs as concatenated 32 byte field elements */
  publicInputs: Uint8Array
}): Uint8Array {
  const { verifierKeyDigest, publicInputs } = options
  if (verifierKeyDigest.length !== VERIFIER_KEY_DIGEST_SIZE) {
    throw new RangeError(
      `verifier key digest must be ${VERIFIER_KEY_DIGEST_SIZE} bytes, got ${verifierKeyDigest.length}`,
    )
  }
  if (publicInputs.length % FIELD_ELEMENT_SIZE !== 0) {
    throw new RangeError(`public inputs must be a multiple of ${FIELD_ELEMENT_SIZE} bytes, got ${publicInputs.length}`)
  }

  const message = new Uint8Array(TEE_ATTESTATION_DOMAIN.length + VERIFIER_KEY_DIGEST_SIZE + 4 + publicInputs.length)
  message.set(TEE_ATTESTATION_DOMAIN, 0)
  message.set(verifierKeyDigest, TEE_ATTESTATION_DOMAIN.length)
  const publicInputCountOffset = TEE_ATTESTATION_DOMAIN.length + VERIFIER_KEY_DIGEST_SIZE
  new DataView(message.buffer).setUint32(publicInputCountOffset, publicInputs.length / FIELD_ELEMENT_SIZE, false)
  message.set(publicInputs, publicInputCountOffset + 4)
  return message
}

/**
 * The SHA-512/256 digest of an attestation message: the 32 bytes the enclave
 * signs, the logic sig verifies and the pool recomputes with the `sha512_256`
 * opcode.
 */
export function teeAttestationDigest(message: Uint8Array): Uint8Array {
  return new Uint8Array(createHash('sha512-256').update(message).digest())
}

/** The note carrying an attestation: the signature followed by the digest it covers */
export function teeAttestationNote(options: { signature: Uint8Array; digest: Uint8Array }): Uint8Array {
  const { signature, digest } = options
  if (signature.length !== ED25519_SIGNATURE_SIZE) {
    throw new RangeError(`signature must be ${ED25519_SIGNATURE_SIZE} bytes, got ${signature.length}`)
  }
  if (digest.length !== TEE_ATTESTATION_DIGEST_SIZE) {
    throw new RangeError(`digest must be ${TEE_ATTESTATION_DIGEST_SIZE} bytes, got ${digest.length}`)
  }
  const note = new Uint8Array(signature.length + digest.length)
  note.set(signature, 0)
  note.set(digest, signature.length)
  return note
}

/**
 * The `ALLOWED_METHODS` template variable of `PrivacyPool`:
 * `(4 byte selector || sha256(verifier key))` per method the pool may handle.
 *
 * Each circuit contributes two entries: its stage selector, which computes the
 * digest the enclave signs, and its apply selector, which rebuilds that digest
 * from the pending box. The pool uses both to pin each method to a circuit. The
 * logic sig still compiles in only the apply selectors, because the TEE never
 * submits a stage call.
 */
export function poolAllowedMethods(methods: TeeVerifierMethod[]): Uint8Array {
  const entries: Array<{ selector: Uint8Array; verifierKeyDigest: Uint8Array }> = []

  for (const method of methods) {
    if (method.verifierKeyDigest.length !== VERIFIER_KEY_DIGEST_SIZE) {
      throw new RangeError(
        `verifier key digest must be ${VERIFIER_KEY_DIGEST_SIZE} bytes, got ${method.verifierKeyDigest.length}`,
      )
    }

    const stageSignature = stageSignatureFor(method.signature)
    if (stageSignature !== undefined) {
      entries.push({
        selector: ABIMethod.fromSignature(stageSignature).getSelector(),
        verifierKeyDigest: method.verifierKeyDigest,
      })
    }
    entries.push({
      selector: ABIMethod.fromSignature(method.signature).getSelector(),
      verifierKeyDigest: method.verifierKeyDigest,
    })
  }

  const allowed = new Uint8Array(entries.length * (4 + VERIFIER_KEY_DIGEST_SIZE))
  entries.forEach((entry, index) => {
    const offset = index * (4 + VERIFIER_KEY_DIGEST_SIZE)
    allowed.set(entry.selector, offset)
    allowed.set(entry.verifierKeyDigest, offset + 4)
  })
  return allowed
}

/** The stage method paired with an apply signature, if it is one of the known circuits */
function stageSignatureFor(applySignature: string): string | undefined {
  for (const circuit of Object.keys(POOL_TEE_METHODS) as PoolCircuit[]) {
    if (POOL_TEE_METHODS[circuit] === applySignature) return POOL_STAGE_METHODS[circuit]
  }
  return undefined
}

/** The PKCS#8 wrapper around a raw Ed25519 seed */
const PKCS8_ED25519_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex')

/**
 * Sign a digest with a raw Ed25519 key.
 *
 * `algosdk.signBytes` domain separates what it signs with "MX", which neither the
 * enclave nor `ed25519verify_bare` expects, so the raw signature is produced here
 * instead.
 */
function signEd25519(message: Uint8Array, secretKey: Uint8Array): Uint8Array {
  if (secretKey.length !== 32 && secretKey.length !== 64) {
    throw new RangeError(`secret key must be 32 or 64 bytes, got ${secretKey.length}`)
  }
  // `algosdk` secret keys are seed || public key; PKCS#8 wraps only the seed
  const seed = Buffer.from(secretKey.subarray(0, 32))
  const key = createPrivateKey({
    key: Buffer.concat([PKCS8_ED25519_PREFIX, seed]),
    format: 'der',
    type: 'pkcs8',
  })
  return new Uint8Array(sign(null, message, key))
}

/**
 * Sign a statement with an Ed25519 secret key, returning the attestation note a
 * TEE call carries.
 *
 * The signature covers `teeAttestationDigest(encodeTeeAttestationMessage(…))`,
 * exactly as the enclave signs it. The enclave's key never leaves it, so this is
 * for tests and local tooling that emulate `sgx-app`.
 */
export function signTeeAttestation(options: {
  /** The Ed25519 secret key, as `algosdk` accounts carry it (seed and public key) */
  secretKey: Uint8Array
  verifierKeyDigest: Uint8Array
  publicInputs: Uint8Array
}): Uint8Array {
  const message = encodeTeeAttestationMessage(options)
  const digest = teeAttestationDigest(message)
  return teeAttestationNote({ signature: signEd25519(digest, options.secretKey), digest })
}

/** A group-2 pool method the enclave may authorize */
export type TeeVerifierMethod = {
  /** The method's ARC-4 signature, such as `spend(txn,uint64[])void` */
  signature: string
  /** `sha256` of the ProveKit verifier key of the circuit the method expects */
  verifierKeyDigest: Uint8Array
}

export type CompileTeeVerifierOptions = {
  /** The enclave's Ed25519 public key */
  ed25519PublicKey: Uint8Array
  /**
   * The group-2 apply methods the enclave may authorize. Only their selectors are
   * compiled into the logic sig; the verifier-key digests - and the matching
   * stage selectors - go into the pool's `ALLOWED_METHODS` template variable (see
   * `poolAllowedMethods`).
   */
  methods: TeeVerifierMethod[]
  /** The `PrivacyPool` application id */
  poolAppId: bigint | number
  /** TEAL sources to assemble, overriding the program bundled with this package */
  teal?: string
}

/** Substitute a template variable's value into TEAL, leaving the comments which refer to it alone */
function substituteTemplateVariable(teal: string, name: string, value: string) {
  return teal
    .split('\n')
    .map((line) => {
      const comment = line.indexOf('//')
      const code = comment === -1 ? line : line.slice(0, comment)
      return code.replace(new RegExp(`\\bTMPL_${name}\\b`, 'g'), value) + line.slice(code.length)
    })
    .join('\n')
}

function byteLiteral(value: Uint8Array): string {
  return `0x${bytesToHex(value)}`
}

function uintLiteral(value: bigint | number): string {
  const number = BigInt(value)
  if (number < 0n) throw new RangeError('template variable value must not be negative')
  return number.toString()
}

/**
 * The `TeeVerifier` logic sig for one enclave key and one pool.
 *
 * The allowed method selectors are pinned at compile time, so a new method needs
 * a newly compiled logic sig, and therefore a new TEE verifier address. The pool is
 * compiled against the matching verifier-key digests, so a new circuit (or a
 * rebuilt verifier key) also needs a newly deployed pool.
 */
export class TeeVerifier {
  private constructor(
    /** The assembled program */
    readonly program: Uint8Array,
    /** The enclave's Ed25519 public key the program pins */
    readonly ed25519PublicKey: Uint8Array,
    private readonly teal: string[],
    private readonly sourceMap: ProgramSourceMap,
  ) {}

  /**
   * Assemble the logic sig through algod
   *
   * The TEAL compiled from `contracts/tee_verifier.algo.ts` is bundled with this
   * package. Pass `teal` to assemble another program instead, such as a freshly
   * built one during development.
   */
  static async compile(algod: Algodv2, options: CompileTeeVerifierOptions): Promise<TeeVerifier> {
    const allowedMethods = new Uint8Array(options.methods.length * 4)
    options.methods.forEach((method, index) => {
      allowedMethods.set(ABIMethod.fromSignature(method.signature).getSelector(), index * 4)
    })

    let teal = options.teal ?? TEE_VERIFIER_TEAL
    teal = substituteTemplateVariable(teal, 'ED25519_PUBKEY', byteLiteral(options.ed25519PublicKey))
    teal = substituteTemplateVariable(teal, 'ALLOWED_METHODS', byteLiteral(allowedMethods))
    teal = substituteTemplateVariable(teal, 'POOL_APP_ID', uintLiteral(options.poolAppId))

    const response = await algod.compile(teal).sourcemap(true).do()
    return new TeeVerifier(
      base64ToBytes(response.result),
      options.ed25519PublicKey,
      teal.split('\n'),
      new ProgramSourceMap(JSON.parse(encodeJSON(response.sourcemap!))),
    )
  }

  /** The logic sig account, which is the pool's `teeVerifier` */
  get account(): LogicSigAccount {
    return new LogicSigAccount(this.program)
  }

  /** The TEE verifier address to bootstrap the pool with */
  get address(): Address {
    return this.account.address()
  }

  /**
   * A logic sig as a composer sender. The composer simulates the group to work
   * out its fees, signing with each sender's `emptyTxnSigner`, so simulation must
   * execute the logic sig's checks too.
   */
  sender(): ComposerSender {
    const account = this.account
    const signer = makeLogicSigAccountTransactionSigner(account)
    return { address: account.address(), txnSigner: signer, emptyTxnSigner: signer }
  }

  /**
   * The reason the logic sig rejected a transaction: the message of the assert at
   * the program counter reported in the error, or undefined if it was not an
   * assert in this program.
   */
  rejectionReason(error: Error): string | undefined {
    const pc = /pc=(\d+)/.exec(error.message)?.[1]
    if (pc === undefined) return undefined
    const line = this.sourceMap.getLocationForPc(Number(pc))?.line
    const teal = line === undefined ? '' : (this.teal[line] ?? '')
    return /\bassert \/\/ (.+)$/.exec(teal)?.[1]
  }
}
