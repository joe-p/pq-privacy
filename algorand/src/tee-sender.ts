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
import { TEE_SENDER_TEAL } from '../generated/TeeSenderTeal'

/**
 * The pool's TEE sender, as a logic signature.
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
 * The `TeeSender` logic sig (see `contracts/tee_sender.algo.ts`) rebuilds that
 * message, hashes it with `sha512_256` and checks the signature over the digest,
 * so its address can be handed to `PrivacyPool.bootstrap` as the authorized TEE
 * sender. The signature travels in the note of the app call, followed by the
 * public inputs it covers:
 *
 * ```text
 * note = [64 byte signature][32 bytes per public input]
 * ```
 *
 * `PrivacyPool` then asserts those public inputs are the ones the grouped
 * verifier transaction approved.
 */

/** The domain tag the enclave prefixes to every statement it signs (`sgx-app/src/provekit.rs::MESSAGE_DOMAIN`) */
export const TEE_ATTESTATION_DOMAIN = new TextEncoder().encode('pq-privacy/sgx-app/provekit-verify/v3')

/** The Ed25519 signature that prefixes an attestation note */
export const ED25519_SIGNATURE_SIZE = 64

/** The size of one public input (a field element), or of a `sha256` verifier-key digest */
export const FIELD_ELEMENT_SIZE = 32

/**
 * ARC-4 signatures of the pool methods a TEE may authorize.
 *
 * The enclave only signs statements, not method calls, so the logic sig maps a
 * method selector to the verifier-key digest of the circuit that method expects.
 * Methods without a statement - `sealEpoch`, `bootstrap` - are not listed and
 * can never be called from the logic sig.
 */
export const POOL_TEE_METHODS = {
  deposit: 'deposit(txn,pay)void',
  spend: 'spend(txn,txn,uint64[])void',
  withdraw: 'withdraw(txn,txn,uint64[],address)void',
} as const

/** The message whose SHA-512/256 digest the enclave signs after verifying a proof */
export function encodeTeeAttestationMessage(options: {
  /** `sha256` of the ProveKit verifier key the proof was verified against */
  verifierKeyDigest: Uint8Array
  /** The proof's public inputs as concatenated 32 byte field elements */
  publicInputs: Uint8Array
}): Uint8Array {
  const { verifierKeyDigest, publicInputs } = options
  if (verifierKeyDigest.length !== FIELD_ELEMENT_SIZE) {
    throw new RangeError(`verifier key digest must be ${FIELD_ELEMENT_SIZE} bytes, got ${verifierKeyDigest.length}`)
  }
  if (publicInputs.length % FIELD_ELEMENT_SIZE !== 0) {
    throw new RangeError(`public inputs must be a multiple of ${FIELD_ELEMENT_SIZE} bytes, got ${publicInputs.length}`)
  }

  const message = new Uint8Array(TEE_ATTESTATION_DOMAIN.length + FIELD_ELEMENT_SIZE + 4 + publicInputs.length)
  message.set(TEE_ATTESTATION_DOMAIN, 0)
  message.set(verifierKeyDigest, TEE_ATTESTATION_DOMAIN.length)
  const publicInputCountOffset = TEE_ATTESTATION_DOMAIN.length + FIELD_ELEMENT_SIZE
  new DataView(message.buffer).setUint32(publicInputCountOffset, publicInputs.length / FIELD_ELEMENT_SIZE, false)
  message.set(publicInputs, publicInputCountOffset + 4)
  return message
}

/**
 * The SHA-512/256 digest of an attestation message: the 32 bytes the enclave
 * signs and the logic sig recomputes with the `sha512_256` opcode.
 */
export function teeAttestationDigest(message: Uint8Array): Uint8Array {
  return new Uint8Array(createHash('sha512-256').update(message).digest())
}

/** The note carrying an attestation: the signature followed by the public inputs it covers */
export function teeAttestationNote(options: { signature: Uint8Array; publicInputs: Uint8Array }): Uint8Array {
  const { signature, publicInputs } = options
  if (signature.length !== ED25519_SIGNATURE_SIZE) {
    throw new RangeError(`signature must be ${ED25519_SIGNATURE_SIZE} bytes, got ${signature.length}`)
  }
  const note = new Uint8Array(signature.length + publicInputs.length)
  note.set(signature, 0)
  note.set(publicInputs, signature.length)
  return note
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
  const signature = signEd25519(teeAttestationDigest(message), options.secretKey)
  return teeAttestationNote({ signature, publicInputs: options.publicInputs })
}

/** A pool method the enclave may authorize */
export type TeeSenderMethod = {
  /** The method's ARC-4 signature, such as `spend(txn,txn,uint64[])void` */
  signature: string
  /** `sha256` of the ProveKit verifier key of the circuit the method expects */
  verifierKeyDigest: Uint8Array
}

export type CompileTeeSenderOptions = {
  /** The enclave's Ed25519 public key */
  ed25519PublicKey: Uint8Array
  /** The pool methods the enclave may authorize, each with its circuit's verifier-key digest */
  methods: TeeSenderMethod[]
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
 * The `TeeSender` logic sig for one enclave key and one pool.
 *
 * The verifier-key digests are pinned at compile time, so a new circuit (or a
 * rebuilt verifier key) needs a newly compiled logic sig, and therefore a new
 * TEE sender address.
 */
export class TeeSender {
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
   * The TEAL compiled from `contracts/tee_sender.algo.ts` is bundled with this
   * package. Pass `teal` to assemble another program instead, such as a freshly
   * built one during development.
   */
  static async compile(algod: Algodv2, options: CompileTeeSenderOptions): Promise<TeeSender> {
    const allowedMethods = new Uint8Array(
      options.methods.length * (4 + FIELD_ELEMENT_SIZE),
    )
    options.methods.forEach((method, index) => {
      const offset = index * (4 + FIELD_ELEMENT_SIZE)
      if (method.verifierKeyDigest.length !== FIELD_ELEMENT_SIZE) {
        throw new RangeError(`verifier key digest must be ${FIELD_ELEMENT_SIZE} bytes, got ${method.verifierKeyDigest.length}`)
      }
      allowedMethods.set(ABIMethod.fromSignature(method.signature).getSelector(), offset)
      allowedMethods.set(method.verifierKeyDigest, offset + 4)
    })

    let teal = options.teal ?? TEE_SENDER_TEAL
    teal = substituteTemplateVariable(teal, 'ED25519_PUBKEY', byteLiteral(options.ed25519PublicKey))
    teal = substituteTemplateVariable(teal, 'ALLOWED_METHODS', byteLiteral(allowedMethods))
    teal = substituteTemplateVariable(teal, 'POOL_APP_ID', uintLiteral(options.poolAppId))

    const response = await algod.compile(teal).sourcemap(true).do()
    return new TeeSender(
      base64ToBytes(response.result),
      options.ed25519PublicKey,
      teal.split('\n'),
      new ProgramSourceMap(JSON.parse(encodeJSON(response.sourcemap!))),
    )
  }

  /** The logic sig account, which is the pool's `teeSender` */
  get account(): LogicSigAccount {
    return new LogicSigAccount(this.program)
  }

  /** The TEE sender address to bootstrap the pool with */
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
