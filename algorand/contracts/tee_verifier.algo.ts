import type { bytes, uint64 } from "@algorandfoundation/algorand-typescript";
import {
  assert,
  Bytes,
  Global,
  LogicSig,
  logicsig,
  OnCompleteAction,
  op,
  TemplateVar,
  TransactionType,
  Txn,
} from "@algorandfoundation/algorand-typescript";

/**
 * The pool's TEE verifier, as a logic signature.
 *
 * `PrivacyPool` authorizes its state-changing methods by the sender of the call
 * (`teeVerifiers`), and the enclave holds the only key that can send them. When
 * that account is this logic sig instead of an Ed25519 account, *anyone* can
 * submit transactions from it, so the program has to re-establish the enclave's
 * authorization itself: it approves a call only if the enclave signed a digest
 * that `PrivacyPool` then matches against the statement the call acts on.
 *
 * The enclave (`sgx-app`, command `0x03`) verifies a ProveKit proof and signs
 * the SHA-512/256 digest of this message (see
 * `provekit.rs::encode_message` and `provekit.rs::attestation_digest`):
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
 * The note of the TEE's app call carries that digest next to the signature:
 *
 * ```text
 * note = [64 byte Ed25519 signature][32 byte SHA-512/256 digest]
 * ```
 *
 * A logic sig never sees the proof's public inputs - they live in the pending
 * statement the stage group recorded under this digest - so it cannot rebuild
 * the message. It only checks that the enclave signed the digest in the note.
 * `PrivacyPool` recomputes the digest from the staged public inputs and its
 * pinned verifier-key digest, and refuses the call unless the two match; that is
 * what stops an attestation from being replayed against different public inputs
 * or another circuit.
 *
 * The enclave also produces an ML-DSA-65 signature per statement; that half will
 * be verified here (and will lengthen the attestation prefix) once the AVM
 * exposes ML-DSA verification.
 *
 * Template variables:
 *  - `TMPL_ED25519_PUBKEY`: the enclave's Ed25519 public key (32 bytes).
 *  - `TMPL_ALLOWED_METHODS`: the 4 byte ARC-4 selector of every group-2 apply
 *    method the enclave may authorize. Anything else - `bootstrap`, the stage
 *    methods, ... - is refused here; `stage*` is permissionless and does not
 *    carry an enclave signature.
 *  - `TMPL_POOL_APP_ID`: the `PrivacyPool` application id. The logic sig can only
 *    ever call (or fund) that app.
 */
@logicsig({ name: "TeeVerifier", avmVersion: 11 })
export class TeeVerifier extends LogicSig {
  program(): boolean {
    // A logic sig account can be rekeyed by any transaction it approves, so
    // refuse rekeys outright.
    assert(Txn.rekeyTo === Global.zeroAddress, "rekey not allowed");

    if (Txn.typeEnum === TransactionType.Payment) {
      // The pool's fee coverage: a zero amount payment from the TEE, closing its
      // remainder back to the pool, which pays the group fee. It can only move
      // the TEE's balance into the pool, never out of it.
      assert(Txn.amount === 0, "fee coverage must be a zero amount payment");
      assert(
        Txn.receiver.bytes === poolAppAddress(),
        "fee coverage must be paid to the pool",
      );
      assert(
        Txn.closeRemainderTo.bytes === poolAppAddress(),
        "fee coverage must close to the pool",
      );
      return true;
    }

    assert(
      Txn.typeEnum === TransactionType.ApplicationCall,
      "only pool calls and fee coverage are allowed",
    );
    assert(Txn.applicationId.id === poolAppId(), "must call the pool app");
    assert(
      Txn.onCompletion === OnCompleteAction.NoOp,
      "on completion must be no-op",
    );

    // Only the methods the enclave can attest to are allowed. Anything else -
    // `bootstrap`, ... - has no statement for the enclave to sign, and would be
    // authorized by nothing if it were allowed here.
    assert(Txn.numAppArgs > 0, "missing method selector");
    assertAllowedMethod(op.extract(Txn.applicationArgs(0), 0, SELECTOR_SIZE));

    const note = Txn.note;
    assert(
      note.length === ED25519_SIGNATURE_SIZE + DIGEST_SIZE,
      "missing TEE attestation",
    );

    const signature = op.extract(note, 0, ED25519_SIGNATURE_SIZE);
    const digest = op.extract(note, ED25519_SIGNATURE_SIZE, DIGEST_SIZE);

    // The enclave signed this digest. `PrivacyPool` is what proves the digest
    // belongs to the public inputs the stage group recorded.
    assert(
      op.ed25519verifyBare(digest, signature, enclavePublicKey()),
      "TEE attestation signature is invalid",
    );
    return true;
  }
}

/** The Ed25519 signature prefix of an attestation note */
const ED25519_SIGNATURE_SIZE: uint64 = 64;
/** The SHA-512/256 digest the note carries after the signature */
const DIGEST_SIZE: uint64 = 32;
/** An ARC-4 method selector */
const SELECTOR_SIZE: uint64 = 4;

/** The enclave's Ed25519 public key */
function enclavePublicKey(): bytes {
  return TemplateVar<bytes>("ED25519_PUBKEY");
}

/** The ARC-4 selectors of every method the enclave may authorize */
function allowedMethods(): bytes {
  return TemplateVar<bytes>("ALLOWED_METHODS");
}

/** The `PrivacyPool` application id */
function poolAppId(): uint64 {
  return TemplateVar<uint64>("POOL_APP_ID");
}

/**
 * The address of the pool, which is the only account this logic sig can pay.
 *
 * `app_params_get` is not available to logic sigs, so the address is derived the
 * way the protocol does: `sha512_256("appID" || u64be app id)`.
 */
function poolAppAddress(): bytes {
  return op.sha512_256(Bytes("appID").concat(op.itob(poolAppId())));
}

/** Fail unless the method selector is one the enclave may authorize */
function assertAllowedMethod(selector: bytes): void {
  const methods = allowedMethods();
  assert(
    methods.length % SELECTOR_SIZE === 0,
    "invalid allowed methods",
  );

  let allowed = false;
  let index: uint64 = 0;
  while (index < methods.length) {
    if (op.extract(methods, index, SELECTOR_SIZE) === selector) {
      allowed = true;
    }
    index += SELECTOR_SIZE;
  }

  assert(allowed, "method is not authorized by the enclave");
}
