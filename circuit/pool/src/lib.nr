pub mod avm_poseidon2;
pub mod merkle;
pub mod note;

pub use merkle::MERKLE_DEPTH;

// Validate the private input notes against their public Merkle roots and
// nullifiers, returning the total input value.
//
// Each input has its own root so a transaction can combine notes that were
// committed in different tree epochs. Inputs from the same epoch normally use
// the same root, but the circuit only requires each note to be included in the
// root supplied for that input.
fn check_inputs<let IN: u32>(
    in_owner_secret_preimage: [Field; IN],
    in_amount: [u64; IN],
    in_blinding: [Field; IN],
    in_path: [[Field; MERKLE_DEPTH]; IN],
    in_leaf_index: [Field; IN],
    utxo_roots: [Field; IN],
    nullifiers: [Field; IN],
    owner_chain_address: Field,
) -> Field {
    let mut in_total: Field = 0;

    for i in 0..IN {
        let input_owner_hash = crate::note::owner_hash(in_owner_secret_preimage[i]);
        let leaf = crate::note::note_commitment(
            input_owner_hash,
            in_amount[i] as Field,
            in_blinding[i],
            owner_chain_address,
        );
        assert(
            crate::merkle::root(leaf, in_path[i], in_leaf_index[i]) == utxo_roots[i],
            "input is not in the Merkle tree",
        );
        assert(
            crate::note::nullifier(in_owner_secret_preimage[i], leaf) == nullifiers[i],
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
    out_owner_hash: [Field; OUT],
    out_amount: [u64; OUT],
    out_blinding: [Field; OUT],
    out_owner_chain_address: [Field; OUT],
    utxo_leaves: [Field; OUT],
) -> Field {
    let mut out_total: Field = 0;

    for i in 0..OUT {
        let leaf = crate::note::note_commitment(
            out_owner_hash[i],
            out_amount[i] as Field,
            out_blinding[i],
            out_owner_chain_address[i],
        );
        assert(leaf == utxo_leaves[i], "utxo leaf mismatch");

        out_total += out_amount[i] as Field;

        for j in i + 1..OUT {
            assert(utxo_leaves[i] != utxo_leaves[j], "duplicate utxo leaf");
        }
    }

    out_total
}

// A privacy-pool spend with `IN` inputs and `OUT` outputs.
//
// Private inputs describe the notes being spent and the notes being created.
// Public inputs are one Merkle root per input, the input nullifiers, the output
// note commitments, the public fee, and the input notes' owner chain address.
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
    in_owner_secret_preimage: [Field; IN],
    in_amount: [u64; IN],
    in_blinding: [Field; IN],
    in_path: [[Field; MERKLE_DEPTH]; IN],
    in_leaf_index: [Field; IN],
    // Private: output notes being created.
    out_owner_hash: [Field; OUT],
    out_amount: [u64; OUT],
    out_blinding: [Field; OUT],
    out_owner_chain_address: [Field; OUT],
    // Public transaction data.
    utxo_roots: [Field; IN],
    nullifiers: [Field; IN],
    utxo_leaves: [Field; OUT],
    fee: u64,
    owner_chain_address: Field,
) {
    let in_total = check_inputs(
        in_owner_secret_preimage,
        in_amount,
        in_blinding,
        in_path,
        in_leaf_index,
        utxo_roots,
        nullifiers,
        owner_chain_address,
    );
    let out_total = check_outputs(
        out_owner_hash,
        out_amount,
        out_blinding,
        out_owner_chain_address,
        utxo_leaves,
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
    out_owner_hash: [Field; OUT],
    out_amount: [u64; OUT],
    out_blinding: [Field; OUT],
    out_owner_chain_address: [Field; OUT],
    // Public transaction data.
    utxo_leaves: [Field; OUT],
    deposit_amount: u64,
) {
    let out_total = check_outputs(
        out_owner_hash,
        out_amount,
        out_blinding,
        out_owner_chain_address,
        utxo_leaves,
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
    in_owner_secret_preimage: [Field; IN],
    in_amount: [u64; IN],
    in_blinding: [Field; IN],
    in_path: [[Field; MERKLE_DEPTH]; IN],
    in_leaf_index: [Field; IN],
    // Private: change notes being created.
    out_owner_hash: [Field; OUT],
    out_amount: [u64; OUT],
    out_blinding: [Field; OUT],
    out_owner_chain_address: [Field; OUT],
    // Public transaction data.
    utxo_roots: [Field; IN],
    nullifiers: [Field; IN],
    utxo_leaves: [Field; OUT],
    withdraw_recipient: [u64; 4],
    withdraw_amount: u64,
    fee: u64,
    owner_chain_address: Field,
) {
    let _ = withdraw_recipient;

    let in_total = check_inputs(
        in_owner_secret_preimage,
        in_amount,
        in_blinding,
        in_path,
        in_leaf_index,
        utxo_roots,
        nullifiers,
        owner_chain_address,
    );
    let out_total = check_outputs(
        out_owner_hash,
        out_amount,
        out_blinding,
        out_owner_chain_address,
        utxo_leaves,
    );

    assert(
        in_total == out_total + (withdraw_amount as Field) + (fee as Field),
        "input and output values do not balance",
    );
}
