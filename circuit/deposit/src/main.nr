use spend::deposit;

// A one-note privacy-pool deposit.
//
// The public amount is bound to a public note commitment. The receiver
// address, blinding factor, and the account authorized to spend the note are
// private: they are only revealed when the note is later spent.
fn main(
    // Private: the deposit note being created.
    out_receiver_address: Field,
    out_amount: u64,
    out_blinding: Field,
    out_spend_account: Field,
    // Public transaction data.
    output_leaf: pub Field,
    deposit_amount: pub u64,
) {
    deposit(
        [out_receiver_address],
        [out_amount],
        [out_blinding],
        [out_spend_account],
        [output_leaf],
        deposit_amount,
    );
}
