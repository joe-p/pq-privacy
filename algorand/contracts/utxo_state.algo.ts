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
} from "@algorandfoundation/algorand-typescript";
import { PoseidonBn254RotatingTree } from "./rotating_tree.algo";
import { Uint256 } from "@algorandfoundation/algorand-typescript/arc4";

@contract({ avmVersion: 13 })
export class UtxoState extends PoseidonBn254RotatingTree {
  nullifiers = BoxMap<Uint256, bytes<0>>({ keyPrefix: "n" });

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
      // NOTE: We don't do any fee amount checks here since the fees may be partially covered by
      // some other txn in the group
    ) {
      itxn
        .payment({
          receiver: Txn.sender,
          // We always add Global.minBalance assuming the account has 0 ALGO
          amount: Global.minBalance + coverageAmount,
        })
        .submit();
    }
  }

  bootstrapMerkleTree() {
    assert(!this.zeroHashes.exists, "Merkle tree already initialized");
    this.bootstrap();
  }

  /** Assert that the sender address is the creator, which is an account generated within the TEE */
  assertSender() {
    assert(
      Txn.sender === Global.creatorAddress,
      "txn must be sent from creator",
    );
  }

  spend(
    utxoRoot: Uint256,
    utxoFees: uint64,
    nullifiers: Uint256[],
    outs: Uint256[],
  ) {
    this.assertSender();
    const preMBR = Global.currentApplicationAddress.minBalance;

    for (const nullifier of nullifiers) {
      assert(!this.nullifiers(nullifier).exists, "Nullifier already exists");

      this.nullifiers(nullifier).create();
    }

    assert(this.isValidRoot(utxoRoot), "Invalid UTXO root");

    for (const out of outs) {
      this.addLeaf(out);
    }

    const postMBR = Global.currentApplicationAddress.minBalance;

    const nullifierMbr: uint64 = postMBR - preMBR;

    assert(utxoFees >= nullifierMbr, "Fees do not cover storage cost");

    this.maybeCoverFee(utxoFees - nullifierMbr);
  }

  /**
   * Append a deposit note commitment to the tree.
   *
   * The creator (the proof verifier/relayer) calls this after validating a
   * deposit proof. The deposited amount comes directly from the grouped payment,
   * so the contract does not trust a separate caller-supplied amount.
   */
  deposit(payment: gtxn.PaymentTxn, outputLeaf: Uint256) {
    this.assertSender();
    assert(payment.amount > 0, "Deposit amount must be positive");
    assert(
      payment.receiver === Global.currentApplicationAddress,
      "Deposit payment must be sent to app",
    );

    this.addLeaf(outputLeaf);
  }

  /**
   * Spend input notes, append optional change notes, and pay a public recipient.
   *
   * The creator calls this after validating a withdrawal proof whose public
   * inputs include `utxoRoot`, `nullifiers`, change `outs`, `recipient`, and
   * `withdrawAmount`. The inner payment is atomic with the nullifier and tree
   * updates.
   */
  withdraw(
    utxoRoot: Uint256,
    utxoFees: uint64,
    nullifiers: Uint256[],
    outs: Uint256[],
    recipient: Account,
    withdrawAmount: uint64,
  ) {
    this.assertSender();
    assert(withdrawAmount > 0, "Withdrawal amount must be positive");

    const preMBR = Global.currentApplicationAddress.minBalance;

    for (const nullifier of nullifiers) {
      assert(!this.nullifiers(nullifier).exists, "Nullifier already exists");

      this.nullifiers(nullifier).create();
    }

    assert(this.isValidRoot(utxoRoot), "Invalid UTXO root");

    for (const out of outs) {
      this.addLeaf(out);
    }

    const postMBR = Global.currentApplicationAddress.minBalance;

    const nullifierMbr: uint64 = postMBR - preMBR;

    assert(utxoFees >= nullifierMbr, "Fees do not cover storage cost");

    // The app account backs every outstanding note. Never let a withdrawal take
    // it below the minimum balance required by its boxes.
    const appBalance = Global.currentApplicationAddress.balance;
    assert(
      appBalance >= postMBR + withdrawAmount,
      "Insufficient pool balance for withdrawal",
    );

    itxn
      .payment({
        receiver: recipient,
        amount: withdrawAmount,
      })
      .submit();

    this.maybeCoverFee(utxoFees - nullifierMbr);
  }
}
