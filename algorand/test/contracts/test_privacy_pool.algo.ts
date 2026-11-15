import { contract } from "@algorandfoundation/algorand-typescript";
import { PrivacyPool, utxoTree } from "../../contracts/privacy_pool.algo";
import { sealAndRotate } from "../../contracts/rotating_tree.algo";

/**
 * A test-only subclass of the real pool.
 *
 * Production seals an epoch automatically when the tree fills, which a test
 * cannot reach by appending a million leaves. This subclass adds back the
 * partial-epoch seal the tests use to exercise sealed roots and epoch storage
 * funding. Nothing here is deployed in production: the subclass inherits every
 * pool method, box declaration and bit of state, so tests still run the real
 * contract code.
 */
@contract({ avmVersion: 13 })
export class TestPrivacyPool extends PrivacyPool {
  /** Seal the current tree as an epoch and start a fresh tree. */
  sealEpoch() {
    this.assertTeeVerifier();
    sealAndRotate(utxoTree(), this.poolLiability.value);
  }
}
