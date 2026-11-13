use spend::{DEPTH, withdraw};

// A 2-in / 1-out privacy-pool withdrawal.
//
// The single output is a change note. Set its amount to zero to withdraw the
// full remaining balance. The public `withdraw_recipient` is the recipient's
// 32-byte Algorand address encoded as four big-endian u64 limbs.
//
// `spend_account` is the Algorand account committed into both input notes and
// revealed when they are spent. The change note commits to its own, private
// spend account.
fn main(
    // Private: input notes being spent.
    in_spend_secret: [Field; 2],
    in_amount: [u64; 2],
    in_blinding: [Field; 2],
    in_path: [[Field; DEPTH]; 2],
    in_index: [Field; 2],
    // Private: change note being created.
    out_receiver_address: Field,
    out_amount: u64,
    out_blinding: Field,
    out_spend_account: Field,
    // Public transaction data.
    merkle_roots: pub [Field; 2],
    nullifiers: pub [Field; 2],
    output_leaf: pub Field,
    withdraw_recipient: pub [u64; 4],
    withdraw_amount: pub u64,
    fee: pub u64,
    spend_account: pub Field,
) {
    withdraw(
        in_spend_secret,
        in_amount,
        in_blinding,
        in_path,
        in_index,
        [out_receiver_address],
        [out_amount],
        [out_blinding],
        [out_spend_account],
        merkle_roots,
        nullifiers,
        [output_leaf],
        withdraw_recipient,
        withdraw_amount,
        fee,
        spend_account,
    );
}
