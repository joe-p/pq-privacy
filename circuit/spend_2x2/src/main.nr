use pool::{MERKLE_DEPTH, spend};

// A 2-in / 2-out privacy-pool spend.
//
// This wrapper fixes the shape for the generic `spend` circuit. Add another
// package with a different array shape to support a different number of
// inputs and outputs.
//
// `owner_chain_address` is the Algorand address committed into both input
// notes, revealed because the notes are being spent. The output notes commit to
// their own, private owner chain addresses.
fn main(
    // Private: input notes being spent.
    in_owner_secret_preimage: [Field; 2],
    in_amount: [u64; 2],
    in_blinding: [Field; 2],
    in_path: [[Field; MERKLE_DEPTH]; 2],
    in_leaf_index: [Field; 2],
    // Private: output notes being created.
    out_owner_hash: [Field; 2],
    out_amount: [u64; 2],
    out_blinding: [Field; 2],
    out_owner_chain_address: [Field; 2],
    // Public transaction data.
    utxo_roots: pub [Field; 2],
    nullifiers: pub [Field; 2],
    utxo_leaves: pub [Field; 2],
    fee: pub u64,
    owner_chain_address: pub Field,
) {
    spend(
        in_owner_secret_preimage,
        in_amount,
        in_blinding,
        in_path,
        in_leaf_index,
        out_owner_hash,
        out_amount,
        out_blinding,
        out_owner_chain_address,
        utxo_roots,
        nullifiers,
        utxo_leaves,
        fee,
        owner_chain_address,
    );
}
