use spend::deposit;

// A one-note privacy-pool deposit.
//
// The public amount is bound to a public note commitment. Only the receiver
// address and blinding factor are private.
fn main(
    // Private: the deposit note being created.
    out_receiver_address: Field,
    out_amount: u64,
    out_blinding: Field,
    // Public transaction data.
    output_leaf: pub Field,
    deposit_amount: pub u64,
) {
    deposit(
        [out_receiver_address],
        [out_amount],
        [out_blinding],
        [output_leaf],
        deposit_amount,
    );
}
