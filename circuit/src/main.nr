mod merkle;
mod note;

use merkle::DEPTH;
use note::{note_leaf, nullifier, owner_address};

// A 2-in / 2-out privacy-pool spend.
//
// Private inputs describe the two notes being spent and the two notes being
// created. Public inputs are the current Merkle root, the two input nullifiers,
// the two output note commitments, and the public fee.
//
// Value conservation is:
//
//   in_amount[0] + in_amount[1]
//     == out_amount[0] + out_amount[1] + fee
//
// Every amount is a u64, so the circuit enforces the intended integer range.
// The fee is public; amounts, senders, receivers, paths, and blindings remain
// private.
fn main(
    // Private: input notes being spent.
    in_spend_secret: [Field; 2],
    in_amount: [u64; 2],
    in_blinding: [Field; 2],
    in_path: [[Field; DEPTH]; 2],
    in_index: [Field; 2],
    // Private: output notes being created.
    out_receiver_address: [Field; 2],
    out_amount: [u64; 2],
    out_blinding: [Field; 2],
    // Public transaction data.
    merkle_root: pub Field,
    nullifiers: pub [Field; 2],
    output_leaves: pub [Field; 2],
    fee: pub u64,
) {
    // Input 0.
    let owner_address_0 = owner_address(in_spend_secret[0]);
    let leaf_0 = note_leaf(owner_address_0, in_amount[0] as Field, in_blinding[0]);
    assert(
        merkle::root(leaf_0, in_path[0], in_index[0]) == merkle_root,
        "input 0 is not in the Merkle tree",
    );
    assert(nullifier(in_spend_secret[0], leaf_0) == nullifiers[0], "input 0 nullifier mismatch");

    // Input 1.
    let owner_address_1 = owner_address(in_spend_secret[1]);
    let leaf_1 = note_leaf(owner_address_1, in_amount[1] as Field, in_blinding[1]);
    assert(
        merkle::root(leaf_1, in_path[1], in_index[1]) == merkle_root,
        "input 1 is not in the Merkle tree",
    );
    assert(nullifier(in_spend_secret[1], leaf_1) == nullifiers[1], "input 1 nullifier mismatch");

    // The same note must not be supplied twice in one transaction. The
    // application-level nullifier set prevents reuse across transactions.
    assert(nullifiers[0] != nullifiers[1], "duplicate input nullifier");

    // Output notes bind to the receiver's address. The receiver's identity
    // and amount stay private inside the commitment.
    let out_leaf_0 = note_leaf(out_receiver_address[0], out_amount[0] as Field, out_blinding[0]);
    let out_leaf_1 = note_leaf(out_receiver_address[1], out_amount[1] as Field, out_blinding[1]);
    assert(out_leaf_0 == output_leaves[0], "output 0 leaf mismatch");
    assert(out_leaf_1 == output_leaves[1], "output 1 leaf mismatch");
    assert(out_leaf_0 != out_leaf_1, "duplicate output leaf");

    // Value conservation. Casting to Field is safe because each amount is a
    // u64 and the sums for 2-in / 2-out are far below the BN254 modulus.
    let in_total = (in_amount[0] as Field) + (in_amount[1] as Field);
    let out_total = (out_amount[0] as Field) + (out_amount[1] as Field) + (fee as Field);
    assert(in_total == out_total, "input and output values do not balance");
}
