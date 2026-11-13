use pool::deposit;

// A one-note privacy-pool deposit.
//
// The public amount is bound to a public note commitment. The owner hash,
// blinding factor, and the chain address authorized to spend the note are
// private: they are only revealed when the note is later spent.
fn main(
    // Private: the deposit note being created.
    out_owner_hash: Field,
    out_amount: u64,
    out_blinding: Field,
    out_owner_chain_address: Field,
    // Public transaction data.
    utxo_leaf: pub Field,
    deposit_amount: pub u64,
) {
    deposit(
        [out_owner_hash],
        [out_amount],
        [out_blinding],
        [out_owner_chain_address],
        [utxo_leaf],
        deposit_amount,
    );
}
