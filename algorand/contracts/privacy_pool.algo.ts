import {
  Account,
  assert,
  contract,
  BoxMap,
  bytes,
  Global,
  gtxn,
  itxn,
  TransactionType,
  Txn,
  uint64,
  BigUint,
} from "@algorandfoundation/algorand-typescript";
import { PoseidonBn254RotatingTree } from "./rotating_tree.algo";
import { Uint256 } from "@algorandfoundation/algorand-typescript/arc4";

const BN254_MOD = BigUint(
  "0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001",
);

@contract({ avmVersion: 13 })
export class PrivacyPool extends PoseidonBn254RotatingTree {
  nullifiers = BoxMap<Uint256, bytes<0>>({ keyPrefix: "n" });

  // Accounts authorized to submit state-changing calls. It is supplied at bootstrap
  // time and can be rotated by the current sender without changing ownership.
  teeSenders = BoxMap<Account, bytes<0>>({ keyPrefix: "s" });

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

  bootstrap(teeSenders: Account[]) {
    assert(
      Txn.sender === Global.creatorAddress,
      "must be bootstrapped by creator",
    );
    assert(!this.zeroHashes.exists, "Merkle tree already initialized");

    for (const teeSender of teeSenders) {
      this.teeSenders(teeSender).create();
    }

    this.bootstrapTree();
  }

  private assertTeeSender() {
    assert(
      this.teeSenders(Txn.sender).exists,
      "tee txn must be sent from authorized sender",
    );
  }

  /**
   * Assert the owner chain address revealed by the spend proof matches the
   * sender of the grouped authorization transaction.
   *
   * `utxoOwnerChainAddress` is the value the circuit reveals when the input
   * notes are spent. It is committed into every input note at creation time, so
   * it cannot be substituted here: the off-chain verifier only accepts a proof
   * whose public inputs match. The contract's job is to bind that revealed value
   * to an Algorand account that actually signed for the spend.
   *
   * The zero address is a deliberate opt-out: a note created with a zero owner
   * chain address has no on-chain address binding, so the transaction sender
   * check is skipped. Such notes can only be protected by the zero-knowledge
   * proof.
   */
  private assertOwnerChainAddress(
    txnFromOwnerChainAddress: gtxn.Transaction,
    utxoOwnerChainAddress: Uint256,
  ) {
    this.assertTeeSender();

    const ownerChainAddress = utxoOwnerChainAddress.asBigUint();

    if (ownerChainAddress === BigUint(0)) {
      return;
    }

    assert(
      BigUint(txnFromOwnerChainAddress.sender.bytes) % BN254_MOD ===
        ownerChainAddress,
      "owner chain address does not match txn sender",
    );
  }

  /**
   * Rotate the authorized TEE sender. Only the current sender may hand off the
   * role, which lets a TEE-generated account be replaced without recreating the
   * app.
   */
  rotateTeeSender(newTeeSender: Account) {
    this.assertTeeSender();
    this.teeSenders(Txn.sender).delete();
    this.teeSenders(newTeeSender).create();
  }

  /**
   * Seal the current tree as an epoch and start a fresh tree.
   *
   * Notes in the sealed epoch remain spendable by proving against that epoch's
   * final root. This normally happens automatically when the tree fills, but
   * exposing it lets operators and tests seal a partial epoch.
   */
  sealEpoch() {
    this.assertTeeSender();
    this.sealAndRotate();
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
        this.isValidRootForEpoch(rootEpochs[i], utxoRoots[i]),
        "Invalid UTXO root",
      );
    }
  }

  /**
   * Spend input notes and append output notes.
   *
   * Each input supplies the Merkle root it was proven against and the epoch
   * that root belongs to. Inputs may come from different epochs, which lets a
   * transaction combine notes created before and after a tree rotation.
   *
   * The inputs must all have been committed to the same owner chain address,
   * which the proof reveals as `utxoOwnerChainAddress`.
   */
  spend(
    utxoRoots: Uint256[],
    rootEpochs: uint64[],
    poolFee: uint64,
    nullifiers: Uint256[],
    utxoLeaves: Uint256[],
    utxoOwnerChainAddress: Uint256,
    utxoOwnerChainAddressTxn: gtxn.Transaction,
  ) {
    this.assertOwnerChainAddress(
      utxoOwnerChainAddressTxn,
      utxoOwnerChainAddress,
    );
    this.assertValidRoots(utxoRoots, rootEpochs, nullifiers.length);

    const preMBR = Global.currentApplicationAddress.minBalance;

    for (const nullifier of nullifiers) {
      assert(!this.nullifiers(nullifier).exists, "Nullifier already exists");

      this.nullifiers(nullifier).create();
    }

    // The spend fee comes out of burned input-note value, so it reduces the
    // pool's outstanding note liability before any new leaves are appended.
    this.reducePoolLiability(poolFee);

    for (const utxoLeaf of utxoLeaves) {
      this.addLeaf(utxoLeaf);
    }

    const postMBR = Global.currentApplicationAddress.minBalance;

    const nullifierMbr: uint64 = postMBR - preMBR;

    assert(poolFee >= nullifierMbr, "Fees do not cover storage cost");

    this.maybeCoverFee(poolFee - nullifierMbr);
  }

  /**
   * Append a deposit note commitment to the tree.
   *
   * The creator (the proof verifier/relayer) calls this after validating a
   * deposit proof. The deposited amount comes directly from the grouped payment,
   * so the contract does not trust a separate caller-supplied amount.
   */
  deposit(payment: gtxn.PaymentTxn, utxoLeaf: Uint256) {
    this.assertTeeSender();
    assert(payment.amount > 0, "Deposit amount must be positive");
    assert(
      payment.receiver === Global.currentApplicationAddress,
      "Deposit payment must be sent to app",
    );

    this.poolLiability.value += payment.amount;
    this.addLeaf(utxoLeaf);
  }

  /**
   * Spend input notes, append optional change notes, and pay a public recipient.
   *
   * The creator calls this after validating a withdrawal proof whose public
   * inputs include one `utxoRoot` per input, `nullifiers`, change
   * `utxoLeaves`, `recipient`, and `withdrawAmount`. The inner payment is atomic
   * with the nullifier and tree updates.
   */
  withdraw(
    utxoRoots: Uint256[],
    rootEpochs: uint64[],
    poolFee: uint64,
    nullifiers: Uint256[],
    utxoLeaves: Uint256[],
    utxoOwnerChainAddress: Uint256,
    utxoOwnerChainAddressTxn: gtxn.Transaction,
    recipient: Account,
    withdrawAmount: uint64,
  ) {
    this.assertOwnerChainAddress(
      utxoOwnerChainAddressTxn,
      utxoOwnerChainAddress,
    );
    assert(withdrawAmount > 0, "Withdrawal amount must be positive");
    this.assertValidRoots(utxoRoots, rootEpochs, nullifiers.length);

    const preMBR = Global.currentApplicationAddress.minBalance;

    for (const nullifier of nullifiers) {
      assert(!this.nullifiers(nullifier).exists, "Nullifier already exists");

      this.nullifiers(nullifier).create();
    }

    // Burned input-note value pays the withdrawal, fee, and change. Reduce the
    // tracked liability before appending change leaves so an automatic epoch
    // rotation is checked against the post-withdrawal liability.
    this.reducePoolLiability(poolFee);
    this.reducePoolLiability(withdrawAmount);

    for (const utxoLeaf of utxoLeaves) {
      this.addLeaf(utxoLeaf);
    }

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
