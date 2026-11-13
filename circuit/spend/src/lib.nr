pub mod avm_poseidon2;
pub mod merkle;
pub mod note;

pub use merkle::DEPTH;

use merkle::DEPTH as MERKLE_DEPTH;

// Validate the private input notes against their public Merkle roots and
// nullifiers, returning the total input value.
//
// Each input has its own root so a transaction can combine notes that were
// committed in different tree epochs. Inputs from the same epoch normally use
// the same root, but the circuit only requires each note to be included in the
// root supplied for that input.
fn check_inputs<let IN: u32>(
    in_spend_secret: [Field; IN],
    in_amount: [u64; IN],
    in_blinding: [Field; IN],
    in_path: [[Field; MERKLE_DEPTH]; IN],
    in_index: [Field; IN],
    merkle_roots: [Field; IN],
    nullifiers: [Field; IN],
    spend_account: Field,
) -> Field {
    let mut in_total: Field = 0;

    for i in 0..IN {
        let owner_address = crate::note::owner_address(in_spend_secret[i]);
        let leaf = crate::note::note_leaf(
            owner_address,
            in_amount[i] as Field,
            in_blinding[i],
            spend_account,
        );
        assert(
            crate::merkle::root(leaf, in_path[i], in_index[i]) == merkle_roots[i],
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

    in_total
}

// Validate the private output notes against their public commitments, returning
// the total output value.
fn check_outputs<let OUT: u32>(
    out_receiver_address: [Field; OUT],
    out_amount: [u64; OUT],
    out_blinding: [Field; OUT],
    out_spend_account: [Field; OUT],
    output_leaves: [Field; OUT],
) -> Field {
    let mut out_total: Field = 0;

    for i in 0..OUT {
        let leaf = crate::note::note_leaf(
            out_receiver_address[i],
            out_amount[i] as Field,
            out_blinding[i],
            out_spend_account[i],
        );
        assert(leaf == output_leaves[i], "output leaf mismatch");

        out_total += out_amount[i] as Field;

        for j in i + 1..OUT {
            assert(output_leaves[i] != output_leaves[j], "duplicate output leaf");
        }
    }

    out_total
}

// A privacy-pool spend with `IN` inputs and `OUT` outputs.
//
// Private inputs describe the notes being spent and the notes being created.
// Public inputs are one Merkle root per input, the input nullifiers, the output
// note commitments, the public fee, and the input notes' spend account.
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
    out_spend_account: [Field; OUT],
    // Public transaction data.
    merkle_roots: [Field; IN],
    nullifiers: [Field; IN],
    output_leaves: [Field; OUT],
    fee: u64,
    spend_account: Field,
) {
    let in_total = check_inputs(
        in_spend_secret,
        in_amount,
        in_blinding,
        in_path,
        in_index,
        merkle_roots,
        nullifiers,
        spend_account,
    );
    let out_total = check_outputs(
        out_receiver_address,
        out_amount,
        out_blinding,
        out_spend_account,
        output_leaves,
    );

    // Casting each amount to Field is safe because each amount is a u64. For
    // practical circuit sizes the total is also far below the BN254 modulus.
    assert(in_total == out_total + (fee as Field), "input and output values do not balance");
}

// A deposit with `OUT` output notes and no input notes.
//
// The depositor reveals the total deposit amount but keeps the receiver(s),
// per-note amounts, and blinding factors private. The circuit proves that the
// public output commitments open to notes whose amounts sum to `deposit_amount`,
// so the contract can append the commitments without learning who owns them.
pub fn deposit<let OUT: u32>(
    // Private: output notes being created by the deposit.
    out_receiver_address: [Field; OUT],
    out_amount: [u64; OUT],
    out_blinding: [Field; OUT],
    out_spend_account: [Field; OUT],
    // Public transaction data.
    output_leaves: [Field; OUT],
    deposit_amount: u64,
) {
    let out_total = check_outputs(
        out_receiver_address,
        out_amount,
        out_blinding,
        out_spend_account,
        output_leaves,
    );

    assert(out_total == deposit_amount as Field, "deposit amount mismatch");
}

// A withdrawal with `IN` input notes and `OUT` change notes.
//
// Inputs are spent exactly as in `spend`, but part of their value leaves the
// pool to a public recipient. Change notes stay in the pool as normal output
// commitments. `withdraw_recipient` is the recipient's 32-byte address encoded
// as four big-endian u64 limbs; making it public binds the payout destination to
// the proof so a relayer cannot redirect the withdrawal.
//
// Value conservation is:
//
//   sum(in_amount) == sum(out_amount) + withdraw_amount + fee
//
// A withdrawal that spends the whole input can set the change amount to zero.
pub fn withdraw<let IN: u32, let OUT: u32>(
    // Private: input notes being spent.
    in_spend_secret: [Field; IN],
    in_amount: [u64; IN],
    in_blinding: [Field; IN],
    in_path: [[Field; MERKLE_DEPTH]; IN],
    in_index: [Field; IN],
    // Private: change notes being created.
    out_receiver_address: [Field; OUT],
    out_amount: [u64; OUT],
    out_blinding: [Field; OUT],
    out_spend_account: [Field; OUT],
    // Public transaction data.
    merkle_roots: [Field; IN],
    nullifiers: [Field; IN],
    output_leaves: [Field; OUT],
    withdraw_recipient: [u64; 4],
    withdraw_amount: u64,
    fee: u64,
    spend_account: Field,
) {
    let _ = withdraw_recipient;

    let in_total = check_inputs(
        in_spend_secret,
        in_amount,
        in_blinding,
        in_path,
        in_index,
        merkle_roots,
        nullifiers,
        spend_account,
    );
    let out_total = check_outputs(
        out_receiver_address,
        out_amount,
        out_blinding,
        out_spend_account,
        output_leaves,
    );

    assert(
        in_total == out_total + (withdraw_amount as Field) + (fee as Field),
        "input and output values do not balance",
    );
}
