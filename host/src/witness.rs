use {
    crate::crypto::{
        format_field, format_field_array, merkle_levels, merkle_path, merkle_root, note_leaf,
        nullifier, owner_address, root_from_path, DEPTH,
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

    let in_leaves = [
        note_leaf(
            owner_address(in_spend_secret[0]),
            Fr::from(in_amount[0]),
            in_blinding[0],
        ),
        note_leaf(
            owner_address(in_spend_secret[1]),
            Fr::from(in_amount[1]),
            in_blinding[1],
        ),
    ];

    let unrelated_leaves = [
        note_leaf(owner_address(Fr::from(901)), Fr::from(7), Fr::from(9001)),
        note_leaf(owner_address(Fr::from(902)), Fr::from(9), Fr::from(9002)),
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
    let nullifiers = [
        nullifier(in_spend_secret[0], in_leaves[0]),
        nullifier(in_spend_secret[1], in_leaves[1]),
    ];

    // The receiver addresses are hash-derived commitments. The corresponding
    // secrets (333 and 444) are known only by the receivers.
    let out_receiver_address = [owner_address(Fr::from(333)), owner_address(Fr::from(444))];
    let out_amount = [45_u64, 50_u64];
    let out_blinding = [Fr::from(2001), Fr::from(2002)];
    let output_leaves = [
        note_leaf(
            out_receiver_address[0],
            Fr::from(out_amount[0]),
            out_blinding[0],
        ),
        note_leaf(
            out_receiver_address[1],
            Fr::from(out_amount[1]),
            out_blinding[1],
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
    writeln!(
        toml,
        "in_amount = [{}]",
        in_amount
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    )
    .unwrap();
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
    writeln!(
        toml,
        "out_amount = [{}]",
        out_amount
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    )
    .unwrap();
    writeln!(toml, "out_blinding = {}", format_field_array(&out_blinding)).unwrap();
    writeln!(toml, "merkle_root = {}", format_field(root)).unwrap();
    writeln!(toml, "nullifiers = {}", format_field_array(&nullifiers)).unwrap();
    writeln!(
        toml,
        "output_leaves = {}",
        format_field_array(&output_leaves)
    )
    .unwrap();
    writeln!(toml, "fee = {fee}").unwrap();

    // Keep the depth visible to readers even though it is a circuit constant.
    writeln!(toml, "# merkle depth = {DEPTH}").unwrap();

    toml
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
            "merkle_root",
            "nullifiers",
            "output_leaves",
            "fee",
        ] {
            assert!(witness.contains(key), "missing {key}");
        }
    }
}
