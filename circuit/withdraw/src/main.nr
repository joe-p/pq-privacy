use pool::{MERKLE_DEPTH, withdraw};

// A 2-in / 1-out privacy-pool withdrawal.
//
// The single output is a change note. Set its amount to zero to withdraw the
// full remaining balance. The public `withdraw_recipient` is the recipient's
// 32-byte Algorand address encoded as four big-endian u64 limbs.
//
// `owner_chain_address` is the Algorand address committed into both input notes
// and revealed when they are spent. The change note commits to its own, private
// owner chain address.
fn main(
    // Private: input notes being spent.
    in_owner_secret_preimage: [Field; 2],
    in_amount: [u64; 2],
    in_blinding: [Field; 2],
    in_path: [[Field; MERKLE_DEPTH]; 2],
    in_leaf_index: [Field; 2],
    // Private: change note being created.
    out_owner_hash: Field,
    out_amount: u64,
    out_blinding: Field,
    out_owner_chain_address: Field,
    // Public transaction data.
    utxo_roots: pub [Field; 2],
    nullifiers: pub [Field; 2],
    utxo_leaf: pub Field,
    withdraw_recipient: pub [u64; 4],
    withdraw_amount: pub u64,
    fee: pub u64,
    owner_chain_address: pub Field,
) {
    withdraw(
        in_owner_secret_preimage,
        in_amount,
        in_blinding,
        in_path,
        in_leaf_index,
        [out_owner_hash],
        [out_amount],
        [out_blinding],
        [out_owner_chain_address],
        utxo_roots,
        nullifiers,
        [utxo_leaf],
        withdraw_recipient,
        withdraw_amount,
        fee,
        owner_chain_address,
    );
}
