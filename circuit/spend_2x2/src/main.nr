use spend::{DEPTH, spend};

// A 2-in / 2-out privacy-pool spend.
//
// This wrapper fixes the shape for the generic `spend` circuit. Add another
// package with a different array shape to support a different number of
// inputs and outputs.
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
    merkle_roots: pub [Field; 2],
    nullifiers: pub [Field; 2],
    output_leaves: pub [Field; 2],
    fee: pub u64,
) {
    spend(
        in_spend_secret,
        in_amount,
        in_blinding,
        in_path,
        in_index,
        out_receiver_address,
        out_amount,
        out_blinding,
        merkle_roots,
        nullifiers,
        output_leaves,
        fee,
    );
}
