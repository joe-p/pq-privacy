import {
  Account,
  assert,
  Box,
  BoxMap,
  bytes,
  Bytes,
  contract,
  Contract,
  ensureBudget,
  FixedArray,
  Global,
  GlobalState,
  gtxn,
  itxn,
  op,
  TemplateVar,
  TransactionType,
  Txn,
  uint64,
  BigUint,
} from "@algorandfoundation/algorand-typescript";
import {
  addLeaf,
  bootstrapTree,
  EPOCHS_PER_BOX,
  isValidRootForEpoch,
  ROOT_CACHE_SIZE,
  TREE_DEPTH,
  TreeKeys,
  TreeState,
} from "./rotating_tree.algo";
import { Uint256 } from "@algorandfoundation/algorand-typescript/arc4";

const BN254_MOD = BigUint(
  "0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001",
);

/** The size of one public input: a 32-byte field element */
const FIELD_ELEMENT_SIZE = 32;

/** The size of one `sha256(verifier.pkv)` slot in the `ALLOWED_METHODS` table */
const VERIFIER_KEY_DIGEST_SIZE = 32;

/**
 * The number of public-input signals each pool circuit commits to.
 *
 * The contract pins these because `stage*` reads the proof's public inputs
 * straight out of the verifier transaction's note: the signal count is what
 * tells a deposit note from a spend note, and an unexpected count means the
 * group is pairing the wrong circuit with this method.
 */
const DEPOSIT_SIGNALS: uint64 = 2;
const SPEND_SIGNALS: uint64 = 8;
const WITHDRAW_SIGNALS: uint64 = 12;

/** Both pool circuits spend exactly two input notes */
const INPUT_COUNT: uint64 = 2;

/**
 * The prefix of an apply call's note: the enclave's Ed25519 signature over the
 * SHA-512/256 digest of the statement it verified. The digest follows it, so an
 * apply call's note is `[signature][digest]`.
 *
 * Ed25519 is 64 bytes. The enclave also produces an ML-DSA-65 signature over the
 * same digest, which will extend this prefix once the AVM can verify it.
 */
const TEE_SIGNATURE_SIZE: uint64 = 64;

/** The SHA-512/256 digest of the attested statement that follows the signature */
const TEE_DIGEST_SIZE = 32;

/** An ARC-4 method selector */
const SELECTOR_SIZE: uint64 = 4;

/** The box-map prefix of proven statements waiting for the TEE apply call */
const PENDING_BOX_PREFIX = "p";

/**
 * A pending statement's value layout.
 *
 * The box key is the digest the enclave signs. The value is
 * `[1 byte action][32 byte stager][8 byte remaining][bitmap][public inputs]`.
 * The action tag binds the statement to the apply method that may attest to it,
 * and the stager address is where the pending-box MBR is refunded when the
 * statement commits.
 *
 * `remaining` starts at the bootstrap TEE threshold and is decremented by each
 * distinct TEE verifier. `bitmap` has one bit per bootstrapped TEE verifier, so
 * the same verifier cannot attest twice; only the call that decrements it to zero
 * performs the tree or money changes.
 */
const PENDING_STATEMENT_HEADER_SIZE: uint64 = 1 + 32 + 8;

/** Offset of the remaining-attestation counter within a pending statement */
const PENDING_REMAINING_OFFSET: uint64 = 1 + 32;

/** Offset of the TEE-verifier bitmap within a pending statement */
const PENDING_BITMAP_OFFSET: uint64 = PENDING_STATEMENT_HEADER_SIZE;

/** The maximum size of an AVM box */
const MAX_BOX_SIZE: uint64 = 32768;

/**
 * Opcode budget for staging or recording a pending statement attestation.
 *
 * The default app-call budget is 700, and these paths hash the statement, touch
 * a box and submit an inner payment. The group's fee payer covers the extra.
 */
const PENDING_STATEMENT_BUDGET: uint64 = 5000;

/** The apply method a pending statement was staged for */
const ACTION_DEPOSIT: uint64 = 1;
const ACTION_SPEND: uint64 = 2;
const ACTION_WITHDRAW: uint64 = 3;

/**
 * Domain tag the enclave prefixes to every statement it signs
 * (`sgx-app/src/provekit.rs::MESSAGE_DOMAIN`).
 */
const MESSAGE_DOMAIN = Bytes.fromHex(
  "70712d707269766163792f7367782d6170702f70726f76656b69742d7665726966792f7633", // pq-privacy/sgx-app/provekit-verify/v3
);

const UTXO_TREE_STATE = "us";
const UTXO_TREE_ROOT_CACHE = "uc";
const UTXO_TREE_ZERO_HASHES = "uz";
const UTXO_TREE_EPOCH_BOXES = "ue";

/**
 * The box keys of the note tree.
 *
 * A pool app has one note tree, so its keys are compiler constants rather than
 * arguments: no call has to carry them, and every box access resolves to a fixed
 * key. This is a function because puya only allows primitives as module-level
 * compile-time constants; a second tree later gets its own function and its own
 * methods.
 */
export function utxoTree(): TreeKeys {
  return {
    state: UTXO_TREE_STATE,
    rootCache: UTXO_TREE_ROOT_CACHE,
    zeroHashes: UTXO_TREE_ZERO_HASHES,
    epochBoxes: UTXO_TREE_EPOCH_BOXES,
  };
}

@contract({ avmVersion: 13 })
export class PrivacyPool extends Contract {
  /**
   * The note tree's boxes, declared for ARC-56 only.
   *
   * The tree functions in `rotating_tree.algo` build their own proxies from
   * `utxoTree()`, so nothing reads or writes through these members. They are
   * here so the compiler emits the tree's layout - box keys, value types and the
   * epoch-box prefix - into ARC-56, which is what lets a client find and decode
   * the tree instead of hardcoding its keys. Unused declarations cost no
   * bytecode and no MBR: only boxes that are actually created cost storage.
   */
  utxoState = Box<TreeState>({ key: UTXO_TREE_STATE });

  utxoRootCache = Box<FixedArray<Uint256, typeof ROOT_CACHE_SIZE>>({
    key: UTXO_TREE_ROOT_CACHE,
  });

  utxoZeroHashes = Box<FixedArray<Uint256, typeof TREE_DEPTH>>({
    key: UTXO_TREE_ZERO_HASHES,
  });

  utxoEpochBoxes = BoxMap<uint64, FixedArray<Uint256, typeof EPOCHS_PER_BOX>>({
    keyPrefix: UTXO_TREE_EPOCH_BOXES,
  });

  nullifiers = BoxMap<Uint256, bytes<0>>({ keyPrefix: "n" });

  // Proven statements waiting for their TEE threshold, keyed by the digest the
  // enclave signs. `stage*` creates one after the grouped UltraHonk verifier has
  // checked the proof; each apply call records one TEE verifier's attestation in
  // it, and the call that reaches the threshold consumes the statement. The box
  // is funded by its stager and that MBR is refunded when it commits.
  pendingStatements = BoxMap<Uint256, bytes>({ keyPrefix: PENDING_BOX_PREFIX });

  // Total value of notes that have been deposited but not yet spent or
  // withdrawn. This is tracked separately from the app account balance so
  // storage growth can never consume funds backing outstanding notes.
  poolLiability = GlobalState<uint64>({ key: "pl" });

  // The number of distinct TEE attestations a statement needs before it commits.
  // Fixed at bootstrap, like the verifier set, so replacing the quorum means
  // deploying a new app.
  teeThreshold = GlobalState<uint64>({ key: "tt" });

  // How many TEE verifiers were bootstrapped. A pending statement reserves one
  // bit per verifier so an attestation cannot be replayed by the same verifier.
  teeVerifierCount = GlobalState<uint64>({ key: "tc" });

  // Accounts authorized to attest to a pending statement, fixed when the app is
  // bootstrapped. There is no way to add or remove one afterwards, so replacing a
  // TEE means deploying a new app. The TEE verifier is normally the `TeeVerifier`
  // logic sig, whose program verifies the enclave's signature over the attested
  // digest; `attestPendingStatement` then matches that digest to the staged
  // public inputs and records the verifier's index. The stored value is the
  // verifier's bitmap index.
  teeVerifiers = BoxMap<Account, uint64>({ keyPrefix: "t" });

  // The HonkVerifier logic sig addresses allowed to verify a proof in a stage
  // group. Each circuit has its own verifier key, and therefore its own logic
  // sig address, so the pool authorizes a set of them at bootstrap time.
  zkVerifiers = BoxMap<Account, bytes<0>>({ keyPrefix: "v" });

  private maybeCoverFee(coverageAmount: uint64) {
    // Don't do anything if...
    if (
      coverageAmount === 0 ||
      // There are no more txns in the group
      Global.groupSize <= Txn.groupIndex + 1 ||
      // The next txn isn't a payment
      gtxn.Transaction(Txn.groupIndex + 1).type !== TransactionType.Payment
    ) {
      return;
    }

    const feePayment = gtxn.PaymentTxn(Txn.groupIndex + 1);

    // Only cover the fee if the next txn is 0 ALGO pay that closes back to the app
    if (
      // We probably don't care who the sender is, but check here just to be safe
      feePayment.sender === Txn.sender &&
      // Checking the receiver is probably superfluous since we later check close, but might as well be safe
      feePayment.receiver === Global.currentApplicationAddress &&
      // Ensure the amount is zero so we can be sure the account is spending Mithras ALGO on anything else
      feePayment.amount === 0 &&
      // Always close to the app to ensure it gets back any excess from the sender
      // This is especially important since we always send Global.minBalance
      // This is also important for the future when fees may be refundable
      feePayment.closeRemainderTo === Global.currentApplicationAddress
    ) {
      // The coverage amount is the part of the spend fee left after paying for
      // nullifier storage. It must also cover the network fee paid by the
      // closing payment; otherwise the app would silently make up the
      // difference from funds backing outstanding notes. The fee may be
      // partially covered by another transaction in the group, in which case
      // feePayment.fee is lower and this bound is still correct.
      assert(
        feePayment.fee <= coverageAmount,
        "Coverage does not cover network fee",
      );

      itxn
        .payment({
          receiver: Txn.sender,
          // We always add Global.minBalance assuming the account has 0 ALGO
          amount: Global.minBalance + coverageAmount,
        })
        .submit();
    }
  }

  bootstrap(
    teeVerifiers: Account[],
    zkVerifiers: Account[],
    teeThreshold: uint64,
  ) {
    assert(
      Txn.sender === Global.creatorAddress,
      "must be bootstrapped by creator",
    );
    const verifierCount: uint64 = teeVerifiers.length;
    assert(verifierCount > 0, "at least one tee verifier is required");
    assert(zkVerifiers.length > 0, "at least one zk verifier is required");
    assert(teeThreshold > 0, "tee threshold must be positive");
    assert(
      teeThreshold <= verifierCount,
      "tee threshold exceeds tee verifier count",
    );

    // Every pending statement reserves one bitmap bit per bootstrapped verifier.
    // Fail here rather than when the first statement is staged if the largest
    // circuit's pending box could not exist.
    const bitmapSize: uint64 = (verifierCount + 7) / 8;
    assert(
      PENDING_STATEMENT_HEADER_SIZE +
        bitmapSize +
        WITHDRAW_SIGNALS * FIELD_ELEMENT_SIZE <=
        MAX_BOX_SIZE,
      "tee verifier bitmap does not fit in a pending box",
    );

    // No notes exist yet, so nothing is reserved. Bootstrap the tree before the
    // verifier loop so a second bootstrap still fails with the tree's own message.
    bootstrapTree(utxoTree(), 0);

    let verifierIndex: uint64 = 0;
    for (const teeVerifier of teeVerifiers) {
      assert(!this.teeVerifiers(teeVerifier).exists, "duplicate tee verifier");
      this.teeVerifiers(teeVerifier).create();
      this.teeVerifiers(teeVerifier).value = verifierIndex;
      verifierIndex += 1;
    }

    for (const zkVerifier of zkVerifiers) {
      this.zkVerifiers(zkVerifier).create();
    }

    this.teeThreshold.value = teeThreshold;
    this.teeVerifierCount.value = verifierCount;
    this.poolLiability.value = 0;
  }

  /** The bootstrapped TEE verifier's bitmap index, if it is authorized */
  protected assertTeeVerifier(): uint64 {
    const verifier = this.teeVerifiers(Txn.sender);
    assert(
      verifier.exists,
      "tee txn must be sent from authorized verifier",
    );
    return verifier.value;
  }

  /** The size in bytes of a pending statement's TEE-verifier bitmap */
  private pendingBitmapSize(): uint64 {
    return (this.teeVerifierCount.value + 7) / 8;
  }

  /**
   * Assert the grouped verifier transaction was sent by an authorized verifier
   * logic sig.
   *
   * The verifier's transaction carries the proof's public inputs in its note, so
   * its sender is what proves a proof was checked in this group. The stage method
   * then records those inputs under the digest the enclave signs instead of
   * trusting a separate argument list, which is what stops a relayer from
   * substituting values the proof never authorized.
   */
  private assertZkVerifier(txnFromZkVerifier: gtxn.Transaction) {
    assert(
      this.zkVerifiers(txnFromZkVerifier.sender).exists,
      "verifier txn must be sent from an authorized verifier",
    );
  }

  /**
   * Verify-and-stage one proven statement for a later TEE apply call.
   *
   * `stage*` is permissionless: the grouped verifier transaction is the only
   * authorization, and its note must contain exactly the public inputs of this
   * circuit. The statement is stored under the digest the enclave signs, so the
   * apply call can later prove the enclave attested to exactly these inputs.
   *
   * The stager funds the pending box's MBR. The exact cost is measured rather
   * than assumed, so the check stays correct if the box encoding changes. The
   * apply call refunds that MBR when it deletes the box.
   */
  private stageStatement(
    zkVerifierTxn: gtxn.Transaction,
    mbrPayment: gtxn.PaymentTxn,
    action: uint64,
    signalCount: uint64,
  ): void {
    ensureBudget(PENDING_STATEMENT_BUDGET);
    this.assertZkVerifier(zkVerifierTxn);

    const publicInputs = zkVerifierTxn.note;
    assert(
      publicInputs.length === signalCount * FIELD_ELEMENT_SIZE,
      "unexpected public input count",
    );

    assert(
      mbrPayment.receiver === Global.currentApplicationAddress,
      "pending box MBR must be paid to the pool",
    );
    assert(
      mbrPayment.sender === Txn.sender,
      "stager must fund the pending box",
    );

    // This is the digest the enclave signs for the same statement. The stage
    // method is pinned to the same verifier-key digest as the apply method, so
    // the box key and the attestation digest agree.
    const digest = op
      .sha512_256(
        MESSAGE_DOMAIN.concat(methodVerifierKeyDigest())
          .concat(op.extract(op.itob(signalCount), 4, 4))
          .concat(publicInputs),
      )
      .toFixed<typeof TEE_DIGEST_SIZE>({ length: TEE_DIGEST_SIZE });

    const bitmapSize = this.pendingBitmapSize();
    const valueSize: uint64 =
      PENDING_STATEMENT_HEADER_SIZE +
      bitmapSize +
      signalCount * FIELD_ELEMENT_SIZE;

    const pendingBox = this.pendingStatements(new Uint256(digest));
    assert(!pendingBox.exists, "statement is already pending");

    const preMbr = Global.currentApplicationAddress.minBalance;
    pendingBox.create({ size: valueSize });
    pendingBox.replace(0, op.extract(op.itob(action), 7, 1));
    pendingBox.replace(1, Txn.sender.bytes);
    pendingBox.replace(
      PENDING_REMAINING_OFFSET,
      op.itob(this.teeThreshold.value),
    );
    // `create` has already zeroed the bitmap.
    pendingBox.replace(
      PENDING_BITMAP_OFFSET + bitmapSize,
      publicInputs,
    );
    const postMbr = Global.currentApplicationAddress.minBalance;
    const boxMbr: uint64 = postMbr - preMbr;

    assert(
      mbrPayment.amount === boxMbr,
      "pending box MBR payment must match the box cost",
    );
  }

  /**
   * Record one TEE attestation for the pending statement in this call's note.
   *
   * The `TeeVerifier` logic sig has already verified the enclave's Ed25519 signature
   * over the digest in the note. The pool's job is to prove that digest belongs to
   * the public inputs that were staged: it looks the box up by the note's digest,
   * checks the action, and rebuilds
   * `sha512_256(domain || sha256(verifier.pkv) || u32be count || public inputs)`
   * from the box value under the verifier-key digest pinned to this apply method.
   *
   * The verifier's bitmap bit is set and the remaining counter is decremented.
   * The same verifier cannot attest twice, so replaying one captured attestation does
   * not advance the quorum. The call that reaches zero deletes the box and
   * refunds its measured MBR to the stager before the caller makes any tree or
   * money changes, so a failed commit reverts the box deletion along with
   * everything else. A call that has not reached the threshold returns empty
   * public inputs and makes no other state changes.
   */
  private attestPendingStatement(
    action: uint64,
    signalCount: uint64,
    verifierIndex: uint64,
  ): bytes {
    ensureBudget(PENDING_STATEMENT_BUDGET);
    const attestation = Txn.note;
    assert(
      attestation.length === TEE_SIGNATURE_SIZE + TEE_DIGEST_SIZE,
      "missing TEE attestation",
    );

    const digest = op
      .extract(attestation, TEE_SIGNATURE_SIZE, TEE_DIGEST_SIZE)
      .toFixed<typeof TEE_DIGEST_SIZE>({ length: TEE_DIGEST_SIZE });
    const pendingBox = this.pendingStatements(new Uint256(digest));
    assert(pendingBox.exists, "pending statement not found");

    const bitmapSize = this.pendingBitmapSize();
    const publicInputsOffset: uint64 =
      PENDING_STATEMENT_HEADER_SIZE + bitmapSize;
    assert(
      pendingBox.length ===
        publicInputsOffset + signalCount * FIELD_ELEMENT_SIZE,
      "unexpected staged statement",
    );
    assert(
      op.btoi(pendingBox.extract(0, 1)) === action,
      "staged action does not match the method",
    );

    const publicInputs = pendingBox.extract(
      publicInputsOffset,
      signalCount * FIELD_ELEMENT_SIZE,
    );

    const message = MESSAGE_DOMAIN.concat(methodVerifierKeyDigest())
      .concat(op.extract(op.itob(signalCount), 4, 4))
      .concat(publicInputs);
    assert(
      op.sha512_256(message) === digest,
      "TEE attestation digest does not match the staged public inputs",
    );

    const remaining = op.btoi(
      pendingBox.extract(PENDING_REMAINING_OFFSET, 8),
    );
    assert(remaining > 0, "tee threshold already reached");
    assert(
      remaining <= this.teeThreshold.value,
      "invalid pending attestation count",
    );

    const bitmapByteOffset: uint64 =
      PENDING_BITMAP_OFFSET + verifierIndex / 8;
    const bitIndex: uint64 = verifierIndex % 8;
    const mask: uint64 = 1 << bitIndex;
    const bitmapByte = pendingBox.extract(bitmapByteOffset, 1);
    const currentByte = op.getByte(bitmapByte, 0);
    assert(
      (currentByte & mask) === 0,
      "tee verifier has already attested",
    );
    pendingBox.replace(
      bitmapByteOffset,
      op.setByte(bitmapByte, 0, currentByte | mask),
    );

    const nextRemaining: uint64 = remaining - 1;
    pendingBox.replace(
      PENDING_REMAINING_OFFSET,
      op.itob(nextRemaining),
    );

    if (nextRemaining > 0) {
      return Bytes();
    }

    const stager = Account(pendingBox.extract(1, 32));

    const preMbr = Global.currentApplicationAddress.minBalance;
    pendingBox.delete();
    const postMbr = Global.currentApplicationAddress.minBalance;
    const refund: uint64 = preMbr - postMbr;

    if (refund > 0) {
      itxn.payment({ receiver: stager, amount: refund }).submit();
    }

    return publicInputs;
  }

  private noteFieldElement(
    note: bytes,
    index: uint64,
  ): bytes<typeof FIELD_ELEMENT_SIZE> {
    return op
      .extract(note, index * FIELD_ELEMENT_SIZE, FIELD_ELEMENT_SIZE)
      .toFixed<typeof FIELD_ELEMENT_SIZE>({ length: FIELD_ELEMENT_SIZE });
  }

  /** A field-element public input */
  private noteFieldElementU256(note: bytes, index: uint64): Uint256 {
    const elem = this.noteFieldElement(note, index);
    return new Uint256(elem);
  }

  /**
   * A `uint64` public input.
   *
   * Public inputs are field elements which are 32 bytes.
   * The high 24 bytes are zero. Those bytes are checked rather than truncated:
   * the contract's fee and amount arithmetic must be provably 64-bit even if an
   * authorized verifier were faulty.
   */
  private noteUint64(note: bytes, index: uint64): uint64 {
    const elem = this.noteFieldElement(note, index);
    assert(
      op.extract(elem, 0, 24) === op.bzero(24),
      "public input does not fit in a uint64",
    );
    return op.btoi(op.extract(elem, 24, 8));
  }

  /**
   * Assert the owner chain address revealed by the spend proof matches the
   * sender of the grouped authorization transaction.
   *
   * `ownerChainAddress` is the value the circuit reveals when the input notes
   * are spent. It is committed into every input note at creation time, so it
   * cannot be substituted: the contract reads it from the verifier's note and
   * binds it to an Algorand account that actually signed for the spend.
   *
   * The zero address is a deliberate opt-out: a note created with a zero owner
   * chain address has no on-chain address binding, so the transaction sender
   * check is skipped. Such notes can only be protected by the zero-knowledge
   * proof.
   */
  private assertOwnerChainAddress(
    txnFromOwnerChainAddress: gtxn.Transaction,
    ownerChainAddressSignal: bytes,
  ) {
    const ownerChainAddress = BigUint(ownerChainAddressSignal);

    if (ownerChainAddress === BigUint(0)) {
      return;
    }

    assert(
      BigUint(txnFromOwnerChainAddress.sender.bytes) % BN254_MOD ===
        ownerChainAddress,
      "owner chain address does not match txn sender",
    );
  }

  /** Reduce tracked note value, rejecting inconsistent accounting. */
  private reducePoolLiability(amount: uint64): void {
    const liability = this.poolLiability.value;
    assert(amount <= liability, "Pool liability underflow");
    this.poolLiability.value = liability - amount;
  }

  /** Validate one authenticated root per input note. */
  private assertValidRoots(
    utxoRoots: Uint256[],
    rootEpochs: uint64[],
    inputCount: uint64,
    treeKeys: TreeKeys,
  ) {
    assert(
      utxoRoots.length === inputCount,
      "Root count must match nullifier count",
    );
    assert(
      rootEpochs.length === inputCount,
      "Epoch count must match nullifier count",
    );

    for (let i: uint64 = 0; i < inputCount; i++) {
      assert(
        isValidRootForEpoch(treeKeys, rootEpochs[i], utxoRoots[i]),
        "Invalid UTXO root",
      );
    }
  }

  /** Reject a nullifier that is already recorded, then record it */
  private recordNullifier(nullifier: Uint256): void {
    assert(!this.nullifiers(nullifier).exists, "Nullifier already exists");
    this.nullifiers(nullifier).create();
  }

  /**
   * Stage a proven deposit statement for the TEE apply call.
   *
   * Permissionless: the grouped UltraHonk verifier transaction is the only
   * authorization. The stager funds the pending box and is refunded when the
   * statement is applied. See `stageStatement`.
   */
  stageDeposit(
    zkVerifierTxn: gtxn.Transaction,
    mbrPayment: gtxn.PaymentTxn,
  ) {
    this.stageStatement(
      zkVerifierTxn,
      mbrPayment,
      ACTION_DEPOSIT,
      DEPOSIT_SIGNALS,
    );
  }

  /** Stage a proven spend statement for the TEE apply call. */
  stageSpend(
    zkVerifierTxn: gtxn.Transaction,
    mbrPayment: gtxn.PaymentTxn,
  ) {
    this.stageStatement(
      zkVerifierTxn,
      mbrPayment,
      ACTION_SPEND,
      SPEND_SIGNALS,
    );
  }

  /** Stage a proven withdrawal statement for the TEE apply call. */
  stageWithdraw(
    zkVerifierTxn: gtxn.Transaction,
    mbrPayment: gtxn.PaymentTxn,
  ) {
    this.stageStatement(
      zkVerifierTxn,
      mbrPayment,
      ACTION_WITHDRAW,
      WITHDRAW_SIGNALS,
    );
  }

  /**
   * Record a TEE attestation for a spend, committing it at the threshold.
   *
   * Each call from a bootstrapped TEE verifier records one attestation in the
   * pending statement named by the note digest. Until the bootstrap threshold is
   * reached, the call succeeds without changing the tree, nullifiers, liability
   * or balances. The call that reaches the threshold consumes the statement and
   * performs the spend.
   *
   * The public inputs are read from the pending statement in the order the
   * circuit declares them: two Merkle roots, two nullifiers, two output
   * commitments, the pool fee, and the owner chain address of the inputs.
   * `stageSpend` and the grouped UltraHonk verifier ran in an earlier transaction
   * group.
   *
   * Each input supplies the Merkle root it was proven against and the epoch that
   * root belongs to. Inputs may come from different epochs, which lets a
   * transaction combine notes created before and after a tree rotation.
   *
   * The inputs must all have been committed to the same owner chain address,
   * which the proof reveals as the last public input. The TEE verifier's logic sig
   * has already checked the enclave's signature over this call's note digest; see
   * `attestPendingStatement`.
   */
  spend(
    utxoOwnerChainAddressTxn: gtxn.Transaction,
    rootEpochs: uint64[],
  ) {
    const verifierIndex = this.assertTeeVerifier();

    const note = this.attestPendingStatement(
      ACTION_SPEND,
      SPEND_SIGNALS,
      verifierIndex,
    );
    if (note.length === 0) {
      return;
    }

    assert(
      rootEpochs.length === INPUT_COUNT,
      "Epoch count must match input count",
    );

    const utxoRoots = [
      this.noteFieldElementU256(note, 0),
      this.noteFieldElementU256(note, 1),
    ];
    const nullifiers = [
      this.noteFieldElementU256(note, 2),
      this.noteFieldElementU256(note, 3),
    ];
    const utxoLeaves = [
      this.noteFieldElementU256(note, 4),
      this.noteFieldElementU256(note, 5),
    ];
    const poolFee = this.noteUint64(note, 6);

    this.assertOwnerChainAddress(
      utxoOwnerChainAddressTxn,
      this.noteFieldElement(note, 7),
    );
    const treeKeys = utxoTree();
    this.assertValidRoots(utxoRoots, rootEpochs, INPUT_COUNT, treeKeys);

    const preMBR = Global.currentApplicationAddress.minBalance;

    for (const nullifier of nullifiers) {
      this.recordNullifier(nullifier);
    }

    // The spend fee comes out of burned input-note value, so it reduces the
    // pool's outstanding note liability before any new leaves are appended.
    this.reducePoolLiability(poolFee);

    for (const utxoLeaf of utxoLeaves) {
      addLeaf(treeKeys, utxoLeaf, this.poolLiability.value);
    }

    const postMBR = Global.currentApplicationAddress.minBalance;

    const nullifierMbr: uint64 = postMBR - preMBR;

    assert(poolFee >= nullifierMbr, "Fees do not cover storage cost");

    this.maybeCoverFee(poolFee - nullifierMbr);
  }

  /**
   * Record a TEE attestation for a deposit, committing it at the threshold.
   *
   * Until the bootstrap threshold is reached, the call must carry a zero-amount
   * payment: it only records an attestation and must not move the depositor's
   * funds. The call that reaches the threshold consumes the statement, requires
   * the real deposit payment, and appends the note commitment to the tree.
   *
   * The public inputs are read from the pending statement: the output leaf, then
   * the deposited amount. The amount must also equal the grouped payment, because
   * that is where the funds come from. `stageDeposit` and the grouped UltraHonk
   * verifier ran in an earlier transaction group. The TEE verifier's logic sig has
   * already checked the enclave's signature over this call's note digest; see
   * `attestPendingStatement`.
   */
  deposit(payment: gtxn.PaymentTxn) {
    const verifierIndex = this.assertTeeVerifier();

    const note = this.attestPendingStatement(
      ACTION_DEPOSIT,
      DEPOSIT_SIGNALS,
      verifierIndex,
    );
    if (note.length === 0) {
      assert(
        payment.amount === 0,
        "only the committing attestation may fund the deposit",
      );
      return;
    }

    const utxoLeaf = this.noteFieldElementU256(note, 0);
    const depositAmount = this.noteUint64(note, 1);

    assert(payment.amount > 0, "Deposit amount must be positive");
    assert(
      payment.receiver === Global.currentApplicationAddress,
      "Deposit payment must be sent to app",
    );
    assert(
      depositAmount === payment.amount,
      "Deposit amount does not match the proof",
    );

    this.poolLiability.value += payment.amount;
    addLeaf(utxoTree(), utxoLeaf, this.poolLiability.value);
  }

  /**
   * Record a TEE attestation for a withdrawal, committing it at the threshold.
   *
   * Each call from a bootstrapped TEE verifier records one attestation. Until the
   * bootstrap threshold is reached, the call succeeds without paying the
   * recipient or changing the tree, nullifiers, liability or balances. The call
   * that reaches the threshold consumes the statement and performs the
   * withdrawal.
   *
   * The public inputs are read from the pending statement: two roots, two
   * nullifiers, the change commitment, the recipient's address as four big-endian
   * uint64 limbs, the withdrawal amount, the pool fee, and the owner chain address
   * of the inputs. `stageWithdraw` and the grouped UltraHonk verifier ran in an
   * earlier transaction group.
   *
   * The revealed recipient is bound to the `recipient` argument so the payout
   * destination is visible in the call, and the inner payment is atomic with the
   * nullifier and tree updates. The TEE verifier's logic sig has already checked the
   * enclave's signature over this call's note digest; see
   * `attestPendingStatement`.
   */
  withdraw(
    utxoOwnerChainAddressTxn: gtxn.Transaction,
    rootEpochs: uint64[],
    recipient: Account,
  ) {
    const verifierIndex = this.assertTeeVerifier();

    const note = this.attestPendingStatement(
      ACTION_WITHDRAW,
      WITHDRAW_SIGNALS,
      verifierIndex,
    );
    if (note.length === 0) {
      return;
    }

    assert(
      rootEpochs.length === INPUT_COUNT,
      "Epoch count must match input count",
    );

    const utxoRoots = [
      this.noteFieldElementU256(note, 0),
      this.noteFieldElementU256(note, 1),
    ];
    const nullifiers = [
      this.noteFieldElementU256(note, 2),
      this.noteFieldElementU256(note, 3),
    ];
    const utxoLeaf = this.noteFieldElementU256(note, 4);
    const recipientBytes = op
      .itob(this.noteUint64(note, 5))
      .concat(op.itob(this.noteUint64(note, 6)))
      .concat(op.itob(this.noteUint64(note, 7)))
      .concat(op.itob(this.noteUint64(note, 8)));
    const withdrawAmount = this.noteUint64(note, 9);
    const poolFee = this.noteUint64(note, 10);

    assert(
      recipientBytes === recipient.bytes,
      "recipient does not match the proof",
    );
    assert(withdrawAmount > 0, "Withdrawal amount must be positive");

    this.assertOwnerChainAddress(
      utxoOwnerChainAddressTxn,
      this.noteFieldElement(note, 11),
    );
    const treeKeys = utxoTree();
    this.assertValidRoots(utxoRoots, rootEpochs, INPUT_COUNT, treeKeys);

    const preMBR = Global.currentApplicationAddress.minBalance;

    for (const nullifier of nullifiers) {
      this.recordNullifier(nullifier);
    }

    // Burned input-note value pays the withdrawal, fee, and change. Reduce the
    // tracked liability before appending change leaves so an automatic epoch
    // rotation is checked against the post-withdrawal liability.
    this.reducePoolLiability(poolFee);
    this.reducePoolLiability(withdrawAmount);

    addLeaf(treeKeys, utxoLeaf, this.poolLiability.value);

    const postMBR = Global.currentApplicationAddress.minBalance;

    const nullifierMbr: uint64 = postMBR - preMBR;

    assert(poolFee >= nullifierMbr, "Fees do not cover storage cost");

    // The app account backs every outstanding note. Never let a withdrawal take
    // it below the minimum balance required by its boxes or below the value of
    // the notes that remain outstanding after this withdrawal.
    const appBalance = Global.currentApplicationAddress.balance;
    assert(
      appBalance >= postMBR + this.poolLiability.value + withdrawAmount,
      "Insufficient pool balance for withdrawal",
    );

    itxn
      .payment({
        receiver: recipient,
        amount: withdrawAmount,
      })
      .submit();

    this.maybeCoverFee(poolFee - nullifierMbr);
  }
}

/**
 * `selector || sha256(verifier key)` for every method the enclave may authorize,
 * pinned at compile time (`TMPL_ALLOWED_METHODS`).
 *
 * The attestation only carries a digest, and the enclave verifies proofs against
 * a caller-supplied verifier key. Pinning the key digest per method is what ties
 * the digest this contract recomputes to a known circuit.
 */
function allowedMethods(): bytes {
  return TemplateVar<bytes>("ALLOWED_METHODS");
}

/**
 * The pinned verifier-key digest of the method this call is invoking.
 *
 * The selector is the first 4 bytes of the first app arg, which every ABI method
 * call carries.
 */
function methodVerifierKeyDigest(): bytes {
  const selector = op.extract(Txn.applicationArgs(0), 0, SELECTOR_SIZE);
  const methods = allowedMethods();
  assert(
    methods.length % (SELECTOR_SIZE + VERIFIER_KEY_DIGEST_SIZE) === 0,
    "invalid allowed methods",
  );

  let digest = Bytes();
  let index: uint64 = 0;
  while (index < methods.length) {
    if (op.extract(methods, index, SELECTOR_SIZE) === selector) {
      digest = op.extract(
        methods,
        index + SELECTOR_SIZE,
        VERIFIER_KEY_DIGEST_SIZE,
      );
    }
    index += SELECTOR_SIZE + VERIFIER_KEY_DIGEST_SIZE;
  }

  assert(
    digest.length === VERIFIER_KEY_DIGEST_SIZE,
    "method is not authorized by the enclave",
  );
  return digest;
}
