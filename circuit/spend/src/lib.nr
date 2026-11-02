pub mod avm_poseidon2;
pub mod merkle;
pub mod note;

pub use merkle::DEPTH;

use merkle::DEPTH as MERKLE_DEPTH;

// A privacy-pool spend with `IN` inputs and `OUT` outputs.
//
// Private inputs describe the notes being spent and the notes being created.
// Public inputs are the current Merkle root, the input nullifiers, the output
// note commitments, and the public fee.
//
// Value conservation is:
//
//   sum(in_amount) == sum(out_amount) + fee
//
// Every amount is a u64, so the circuit enforces the intended integer range.
// The fee is public; amounts, senders, receivers, paths, and blindings remain
// private.
//
// The entry point cannot be generic in Noir, so each concrete shape gets a
// small `main.nr` wrapper that fixes `IN` and `OUT`.
pub fn spend<let IN: u32, let OUT: u32>(
    // Private: input notes being spent.
    in_spend_secret: [Field; IN],
    in_amount: [u64; IN],
    in_blinding: [Field; IN],
    in_path: [[Field; MERKLE_DEPTH]; IN],
    in_index: [Field; IN],
    // Private: output notes being created.
    out_receiver_address: [Field; OUT],
    out_amount: [u64; OUT],
    out_blinding: [Field; OUT],
    // Public transaction data.
    merkle_root: Field,
    nullifiers: [Field; IN],
    output_leaves: [Field; OUT],
    fee: u64,
) {
    let mut in_total: Field = 0;

    for i in 0..IN {
        let owner_address = crate::note::owner_address(in_spend_secret[i]);
        let leaf = crate::note::note_leaf(owner_address, in_amount[i] as Field, in_blinding[i]);
        assert(
            crate::merkle::root(leaf, in_path[i], in_index[i]) == merkle_root,
            "input is not in the Merkle tree",
        );
        assert(
            crate::note::nullifier(in_spend_secret[i], leaf) == nullifiers[i],
            "input nullifier mismatch",
        );

        in_total += in_amount[i] as Field;

        // The same note must not be supplied twice in one transaction. The
        // application-level nullifier set prevents reuse across transactions.
        for j in i + 1..IN {
            assert(nullifiers[i] != nullifiers[j], "duplicate input nullifier");
        }
    }

    let mut out_total: Field = 0;

    for i in 0..OUT {
        let leaf = crate::note::note_leaf(
            out_receiver_address[i],
            out_amount[i] as Field,
            out_blinding[i],
        );
        assert(leaf == output_leaves[i], "output leaf mismatch");

        out_total += out_amount[i] as Field;

        for j in i + 1..OUT {
            assert(output_leaves[i] != output_leaves[j], "duplicate output leaf");
        }
    }

    // Casting each amount to Field is safe because each amount is a u64. For
    // practical circuit sizes the total is also far below the BN254 modulus.
    assert(in_total == out_total + (fee as Field), "input and output values do not balance");
}
