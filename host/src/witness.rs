use {
    crate::crypto::{
        account_field, format_field, format_field_array, merkle_levels, merkle_path, merkle_root,
        note_leaf, nullifier, owner_address, root_from_path, DEPTH, SAMPLE_ACCOUNT_A,
        SAMPLE_ACCOUNT_B,
    },
    provekit_common::FieldElement as Fr,
    std::fmt::Write,
};

/// Build a deterministic sample witness for a 2-in / 2-out privacy-pool spend.
///
/// The tree contains the two input notes at indices 0 and 1, plus two unrelated
/// notes at indices 2 and 3. The remaining depth-20 tree is empty.
pub fn sample_witness_toml() -> String {
    let in_spend_secret = [Fr::from(111), Fr::from(222)];
    let in_amount = [40_u64, 60_u64];
    let in_blinding = [Fr::from(1001), Fr::from(1002)];
    let in_index = [0_usize, 1_usize];

    // Both input notes are controlled by sample account A. A single spend
    // reveals one account for the whole transaction, so every input note must
    // have committed to the same one.
    let spend_account = account_field(&SAMPLE_ACCOUNT_A);
    let other_account = account_field(&SAMPLE_ACCOUNT_B);

    let in_leaves = [
        note_leaf(
            owner_address(in_spend_secret[0]),
            Fr::from(in_amount[0]),
            in_blinding[0],
            spend_account,
        ),
        note_leaf(
            owner_address(in_spend_secret[1]),
            Fr::from(in_amount[1]),
            in_blinding[1],
            spend_account,
        ),
    ];

    let unrelated_leaves = [
        note_leaf(
            owner_address(Fr::from(901)),
            Fr::from(7),
            Fr::from(9001),
            other_account,
        ),
        note_leaf(
            owner_address(Fr::from(902)),
            Fr::from(9),
            Fr::from(9002),
            other_account,
        ),
    ];

    let leaves = [
        in_leaves[0],
        in_leaves[1],
        unrelated_leaves[0],
        unrelated_leaves[1],
    ];
    let levels = merkle_levels(&leaves);
    let root = merkle_root(&levels);

    let in_paths = in_index.map(|index| merkle_path(&levels, index));
    // Both sample inputs live in the same tree epoch, so they share a root.
    let in_roots = [root; 2];
    let nullifiers = [
        nullifier(in_spend_secret[0], in_leaves[0]),
        nullifier(in_spend_secret[1], in_leaves[1]),
    ];

    // The receiver addresses are hash-derived commitments. The corresponding
    // secrets (333 and 444) are known only by the receivers.
    let out_receiver_address = [owner_address(Fr::from(333)), owner_address(Fr::from(444))];
    let out_amount = [45_u64, 50_u64];
    let out_blinding = [Fr::from(2001), Fr::from(2002)];
    // Output notes commit to an account, but it stays private: the first output
    // belongs to account A and the second to account B.
    let out_spend_account = [spend_account, other_account];
    let output_leaves = [
        note_leaf(
            out_receiver_address[0],
            Fr::from(out_amount[0]),
            out_blinding[0],
            out_spend_account[0],
        ),
        note_leaf(
            out_receiver_address[1],
            Fr::from(out_amount[1]),
            out_blinding[1],
            out_spend_account[1],
        ),
    ];
    let fee = 5_u64;

    // Sanity-check the generated witness before handing it to the prover.
    assert_eq!(
        in_amount[0] + in_amount[1],
        out_amount[0] + out_amount[1] + fee
    );
    for (index, leaf) in in_leaves.iter().enumerate() {
        assert_eq!(
            root_from_path(*leaf, &in_paths[index], in_index[index]),
            root
        );
    }

    let mut toml = String::new();

    writeln!(
        toml,
        "in_spend_secret = {}",
        format_field_array(&in_spend_secret)
    )
    .unwrap();
    writeln!(toml, "in_amount = {}", format_u64_array(&in_amount)).unwrap();
    writeln!(toml, "in_blinding = {}", format_field_array(&in_blinding)).unwrap();

    writeln!(toml, "in_path = [").unwrap();
    for path in &in_paths {
        writeln!(toml, "  {},", format_field_array(path)).unwrap();
    }
    writeln!(toml, "]").unwrap();

    writeln!(
        toml,
        "in_index = [{}]",
        in_index
            .iter()
            .map(usize::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    )
    .unwrap();
    writeln!(
        toml,
        "out_receiver_address = {}",
        format_field_array(&out_receiver_address)
    )
    .unwrap();
    writeln!(toml, "out_amount = {}", format_u64_array(&out_amount)).unwrap();
    writeln!(toml, "out_blinding = {}", format_field_array(&out_blinding)).unwrap();
    writeln!(
        toml,
        "out_spend_account = {}",
        format_field_array(&out_spend_account)
    )
    .unwrap();
    writeln!(toml, "merkle_roots = {}", format_field_array(&in_roots)).unwrap();
    writeln!(toml, "nullifiers = {}", format_field_array(&nullifiers)).unwrap();
    writeln!(
        toml,
        "output_leaves = {}",
        format_field_array(&output_leaves)
    )
    .unwrap();
    writeln!(toml, "fee = {fee}").unwrap();
    writeln!(toml, "spend_account = {}", format_field(spend_account)).unwrap();

    // Keep the depth visible to readers even though it is a circuit constant.
    writeln!(toml, "# merkle depth = {DEPTH}").unwrap();

    toml
}

/// Build a deterministic sample witness for a one-note deposit.
pub fn sample_deposit_witness_toml() -> String {
    let receiver_address = owner_address(Fr::from(333));
    let amount = 25_u64;
    let blinding = Fr::from(3001);
    // The deposit commits to a spend account too, but it is private: the
    // deposit proof reveals nothing about who may later spend the note.
    let out_spend_account = account_field(&SAMPLE_ACCOUNT_A);
    let output_leaf = note_leaf(
        receiver_address,
        Fr::from(amount),
        blinding,
        out_spend_account,
    );

    let mut toml = String::new();

    writeln!(
        toml,
        "out_receiver_address = {}",
        format_field(receiver_address)
    )
    .unwrap();
    writeln!(toml, "out_amount = {amount}").unwrap();
    writeln!(toml, "out_blinding = {}", format_field(blinding)).unwrap();
    writeln!(
        toml,
        "out_spend_account = {}",
        format_field(out_spend_account)
    )
    .unwrap();
    writeln!(toml, "output_leaf = {}", format_field(output_leaf)).unwrap();
    writeln!(toml, "deposit_amount = {amount}").unwrap();

    toml
}

/// Build a deterministic sample witness for a 2-in / 1-out withdrawal.
///
/// The tree is the same as the sample spend tree. The transaction withdraws 70
/// from inputs worth 100, pays a fee of 5, and keeps 25 as a change note.
pub fn sample_withdraw_witness_toml() -> String {
    let in_spend_secret = [Fr::from(111), Fr::from(222)];
    let in_amount = [40_u64, 60_u64];
    let in_blinding = [Fr::from(1001), Fr::from(1002)];
    let in_index = [0_usize, 1_usize];

    // Both input notes are controlled by sample account A.
    let spend_account = account_field(&SAMPLE_ACCOUNT_A);
    let other_account = account_field(&SAMPLE_ACCOUNT_B);

    let in_leaves = [
        note_leaf(
            owner_address(in_spend_secret[0]),
            Fr::from(in_amount[0]),
            in_blinding[0],
            spend_account,
        ),
        note_leaf(
            owner_address(in_spend_secret[1]),
            Fr::from(in_amount[1]),
            in_blinding[1],
            spend_account,
        ),
    ];

    let unrelated_leaves = [
        note_leaf(
            owner_address(Fr::from(901)),
            Fr::from(7),
            Fr::from(9001),
            other_account,
        ),
        note_leaf(
            owner_address(Fr::from(902)),
            Fr::from(9),
            Fr::from(9002),
            other_account,
        ),
    ];

    let leaves = [
        in_leaves[0],
        in_leaves[1],
        unrelated_leaves[0],
        unrelated_leaves[1],
    ];
    let levels = merkle_levels(&leaves);
    let root = merkle_root(&levels);
    let in_paths = in_index.map(|index| merkle_path(&levels, index));
    // Both sample inputs live in the same tree epoch, so they share a root.
    let in_roots = [root; 2];
    let nullifiers = [
        nullifier(in_spend_secret[0], in_leaves[0]),
        nullifier(in_spend_secret[1], in_leaves[1]),
    ];

    let withdraw_amount = 70_u64;
    let fee = 5_u64;
    let change_amount = in_amount[0] + in_amount[1] - withdraw_amount - fee;
    let out_receiver_address = owner_address(Fr::from(555));
    let out_blinding = Fr::from(4001);
    // The change note returns to the same account that is spending the inputs.
    let out_spend_account = spend_account;
    let output_leaf = note_leaf(
        out_receiver_address,
        Fr::from(change_amount),
        out_blinding,
        out_spend_account,
    );

    // A dummy 32-byte recipient address split into four big-endian u64 limbs.
    let withdraw_recipient = [
        0x1122_3344_5566_7788_u64,
        0x99aa_bbcc_ddee_ff00_u64,
        0x0123_4567_89ab_cdef_u64,
        0xfedc_ba98_7654_3210_u64,
    ];

    assert_eq!(
        in_amount[0] + in_amount[1],
        change_amount + withdraw_amount + fee
    );
    for (index, leaf) in in_leaves.iter().enumerate() {
        assert_eq!(
            root_from_path(*leaf, &in_paths[index], in_index[index]),
            root
        );
    }

    let mut toml = String::new();

    writeln!(
        toml,
        "in_spend_secret = {}",
        format_field_array(&in_spend_secret)
    )
    .unwrap();
    writeln!(toml, "in_amount = {}", format_u64_array(&in_amount)).unwrap();
    writeln!(toml, "in_blinding = {}", format_field_array(&in_blinding)).unwrap();

    writeln!(toml, "in_path = [").unwrap();
    for path in &in_paths {
        writeln!(toml, "  {},", format_field_array(path)).unwrap();
    }
    writeln!(toml, "]").unwrap();

    writeln!(
        toml,
        "in_index = [{}]",
        in_index
            .iter()
            .map(usize::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    )
    .unwrap();
    writeln!(
        toml,
        "out_receiver_address = {}",
        format_field(out_receiver_address)
    )
    .unwrap();
    writeln!(toml, "out_amount = {change_amount}").unwrap();
    writeln!(toml, "out_blinding = {}", format_field(out_blinding)).unwrap();
    writeln!(
        toml,
        "out_spend_account = {}",
        format_field(out_spend_account)
    )
    .unwrap();
    writeln!(toml, "merkle_roots = {}", format_field_array(&in_roots)).unwrap();
    writeln!(toml, "nullifiers = {}", format_field_array(&nullifiers)).unwrap();
    writeln!(toml, "output_leaf = {}", format_field(output_leaf)).unwrap();
    writeln!(
        toml,
        "withdraw_recipient = {}",
        format_u64_array(&withdraw_recipient)
    )
    .unwrap();
    writeln!(toml, "withdraw_amount = {withdraw_amount}").unwrap();
    writeln!(toml, "fee = {fee}").unwrap();
    writeln!(toml, "spend_account = {}", format_field(spend_account)).unwrap();
    writeln!(toml, "# merkle depth = {DEPTH}").unwrap();

    toml
}

fn format_u64_array(values: &[u64]) -> String {
    let values = values
        .iter()
        .map(|value| {
            // TOML integers are signed 64-bit. Larger u64 values (common in
            // address limbs) must be quoted for Noir's input parser.
            if *value > i64::MAX as u64 {
                format!("\"{value}\"")
            } else {
                value.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(", ");
    format!("[{values}]")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_witness_contains_all_inputs() {
        let witness = sample_witness_toml();
        for key in [
            "in_spend_secret",
            "in_amount",
            "in_blinding",
            "in_path",
            "in_index",
            "out_receiver_address",
            "out_amount",
            "out_blinding",
            "out_spend_account",
            "merkle_roots",
            "nullifiers",
            "output_leaves",
            "fee",
            "spend_account",
        ] {
            assert!(witness.contains(key), "missing {key}");
        }
    }

    #[test]
    fn deposit_witness_contains_all_inputs() {
        let witness = sample_deposit_witness_toml();
        for key in [
            "out_receiver_address",
            "out_amount",
            "out_blinding",
            "out_spend_account",
            "output_leaf",
            "deposit_amount",
        ] {
            assert!(witness.contains(key), "missing {key}");
        }
    }

    #[test]
    fn withdraw_witness_contains_all_inputs() {
        let witness = sample_withdraw_witness_toml();
        for key in [
            "in_spend_secret",
            "in_amount",
            "in_blinding",
            "in_path",
            "in_index",
            "out_receiver_address",
            "out_amount",
            "out_blinding",
            "out_spend_account",
            "merkle_roots",
            "nullifiers",
            "output_leaf",
            "withdraw_recipient",
            "withdraw_amount",
            "fee",
            "spend_account",
        ] {
            assert!(witness.contains(key), "missing {key}");
        }
    }
}
