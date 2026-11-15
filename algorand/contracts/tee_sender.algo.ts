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
 * The pool's TEE sender, as a logic signature.
 *
 * `PrivacyPool` authorizes its state-changing methods by the sender of the call
 * (`teeSenders`), and the enclave holds the only key that can send them. When
 * that account is this logic sig instead of an Ed25519 account, *anyone* can
 * submit transactions from it, so the program has to re-establish the enclave's
 * authorization itself: it approves a call only if the enclave signed the
 * statement the call acts on.
 *
 * The enclave (`sgx-app`, command `0x03`) verifies a ProveKit proof and then
 * signs the SHA-512/256 digest of this message (see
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
 * The proof itself is not signed, so the whole message can be rebuilt on chain
 * from public data, and the enclave's signature input stays 32 bytes no matter
 * how large the public statement is. The signature is carried in the note of
 * the tee's application call, followed by a copy of the public inputs:
 *
 * ```text
 * note = [64 byte Ed25519 signature][32 bytes per public input]
 * ```
 *
 * The program rebuilds the message from that note, hashes it with `sha512_256`
 * and verifies the signature over that digest against the enclave's pinned
 * Ed25519 key. The pool additionally asserts that the public inputs in the note
 * are the ones the grouped verifier transaction approved, which is what stops
 * an attestation from being replayed against different public inputs.
 *
 * `MESSAGE_DOMAIN`, the message layout and the `sha512_256` digest must stay in
 * sync with `sgx-app`. The enclave also produces an ML-DSA-65 signature per
 * statement; that half will be verified here (and will lengthen the attestation
 * prefix) once the AVM exposes ML-DSA verification.
 *
 * Template variables:
 *  - `TMPL_ED25519_PUBKEY`: the enclave's Ed25519 public key (32 bytes).
 *  - `TMPL_ALLOWED_METHODS`: `(4 byte ARC-4 selector || 32 byte sha256 of the
 *    circuit's ProveKit verifier key)` pairs, one per pool method the enclave may
 *    authorize. Pinning the digest is what makes the enclave's signature cover a
 *    statement about a known circuit rather than any circuit a caller chooses.
 *  - `TMPL_POOL_APP_ID`: the `PrivacyPool` application id. The logic sig can only
 *    ever call (or fund) that app.
 */
@logicsig({ name: "TeeSender", avmVersion: 11 })
export class TeeSender extends LogicSig {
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
    // `sealEpoch`, `bootstrap`, ... - has no statement for the enclave to sign,
    // and would be authorized by nothing if it were allowed here.
    assert(Txn.numAppArgs > 0, "missing method selector");
    const verifierKeyDigest = allowedVerifierKeyDigest(
      op.extract(Txn.applicationArgs(0), 0, SELECTOR_SIZE),
    );

    const note = Txn.note;
    assert(
      note.length >= ED25519_SIGNATURE_SIZE + FIELD_ELEMENT_SIZE,
      "missing TEE attestation",
    );
    const publicInputsLength: uint64 = note.length - ED25519_SIGNATURE_SIZE;
    assert(
      publicInputsLength % FIELD_ELEMENT_SIZE === 0,
      "public inputs must be whole field elements",
    );

    const signature = op.extract(note, 0, ED25519_SIGNATURE_SIZE);
    const publicInputs = op.extract(note, ED25519_SIGNATURE_SIZE);
    const publicInputCount: uint64 = publicInputsLength / FIELD_ELEMENT_SIZE;

    // Rebuild the exact message whose digest the enclave signed, from public
    // data only
    const message = MESSAGE_DOMAIN.concat(verifierKeyDigest)
      .concat(op.extract(op.itob(publicInputCount), 4, 4))
      .concat(publicInputs);

    assert(
      op.ed25519verifyBare(
        op.sha512_256(message),
        signature,
        enclavePublicKey(),
      ),
      "TEE attestation signature is invalid",
    );
    return true;
  }
}

/** Domain tag the enclave prefixes to every statement it signs (`sgx-app/src/provekit.rs::MESSAGE_DOMAIN`) */
const MESSAGE_DOMAIN = Bytes.fromHex(
  "70712d707269766163792f7367782d6170702f70726f76656b69742d7665726966792f7633", // pq-privacy/sgx-app/provekit-verify/v3
);

/** The Ed25519 signature prefix of an attestation note */
const ED25519_SIGNATURE_SIZE: uint64 = 64;
/** The size of one public input (a field element), or of a `sha256` verifier-key digest */
const FIELD_ELEMENT_SIZE: uint64 = 32;
/** An ARC-4 method selector */
const SELECTOR_SIZE: uint64 = 4;

/** The enclave's Ed25519 public key */
function enclavePublicKey(): bytes {
  return TemplateVar<bytes>("ED25519_PUBKEY");
}

/** `selector || sha256(verifier key)` for every method the enclave may authorize */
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

/**
 * The pinned verifier-key digest for a method selector, or a failed assert if
 * the method is not one the enclave may authorize.
 */
function allowedVerifierKeyDigest(selector: bytes): bytes {
  const methods = allowedMethods();
  assert(
    methods.length % (SELECTOR_SIZE + FIELD_ELEMENT_SIZE) === 0,
    "invalid allowed methods",
  );

  let digest = Bytes();
  let index: uint64 = 0;
  while (index < methods.length) {
    if (op.extract(methods, index, SELECTOR_SIZE) === selector) {
      digest = op.extract(methods, index + SELECTOR_SIZE, FIELD_ELEMENT_SIZE);
    }
    index += SELECTOR_SIZE + FIELD_ELEMENT_SIZE;
  }

  assert(
    digest.length === FIELD_ELEMENT_SIZE,
    "method is not authorized by the enclave",
  );
  return digest;
}
