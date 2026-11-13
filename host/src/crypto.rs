use {
    crate::avm_poseidon2,
    ark_ff::PrimeField,
    provekit_common::FieldElement as Fr,
    std::fmt::Write,
    taceo_poseidon2::bn254::{t3, t8},
};

pub const MERKLE_DEPTH: usize = 20;

pub const DOMAIN_OWNER: u64 = 1;
pub const DOMAIN_NOTE: u64 = 2;
pub const DOMAIN_NULLIFIER: u64 = 3;

pub fn owner_hash(owner_secret_preimage: Fr) -> Fr {
    t3::permutation(&[Fr::from(DOMAIN_OWNER), owner_secret_preimage, Fr::from(0)])[0]
}

/// A note is bound to its owner, amount, blinding factor, and the Algorand
/// chain address authorized to spend it. The result is the note commitment
/// stored at a Merkle leaf.
///
/// The Noir circuit uses the width-8 permutation because the poseidon2 package
/// has no width-5 permutation; the trailing slots are zero padding. The owner
/// chain address starts private and is revealed when the note is spent.
pub fn note_commitment(owner_hash: Fr, amount: Fr, blinding: Fr, owner_chain_address: Fr) -> Fr {
    t8::permutation(&[
        Fr::from(DOMAIN_NOTE),
        owner_hash,
        amount,
        blinding,
        owner_chain_address,
        Fr::from(0),
        Fr::from(0),
        Fr::from(0),
    ])[0]
}

/// Sample Algorand address A: the 32-byte ed25519 public key behind
/// `ITU42VFZJOCFBPENA5WXGJW4NAXKRJAHQEU5MUQLGLLZOSNFQ2K24N3UR4`.
pub const SAMPLE_ADDRESS_A: [u8; 32] = [
    0x44, 0xe9, 0xcd, 0x54, 0xb9, 0x4b, 0x84, 0x50, 0xbc, 0x8d, 0x07, 0x6d, 0x73, 0x26, 0xdc, 0x68,
    0x2e, 0xa8, 0xa4, 0x07, 0x81, 0x29, 0xd6, 0x52, 0x0b, 0x32, 0xd7, 0x97, 0x49, 0xa5, 0x86, 0x95,
];

/// Sample Algorand address B: the 32-byte ed25519 public key behind
/// `CJWO2LN7X7XVN5JYQXPC23WW4NUWA6QO6FVDBUJZ766A5HBHAHRIAHMX7U`.
pub const SAMPLE_ADDRESS_B: [u8; 32] = [
    0x12, 0x6c, 0xed, 0x2d, 0xbf, 0xbf, 0xef, 0x56, 0xf5, 0x38, 0x85, 0xde, 0x2d, 0x6e, 0xd6, 0xe3,
    0x69, 0x60, 0x7a, 0x0e, 0xf1, 0x6a, 0x30, 0xd1, 0x39, 0xff, 0xbc, 0x0e, 0x9c, 0x27, 0x01, 0xe2,
];

/// Encode a 32-byte Algorand address as the circuit's owner-chain-address field.
///
/// The address does not fit in a BN254 field element, so the bytes are
/// interpreted as a big-endian integer and reduced modulo the BN254 modulus.
/// This is exactly the encoding the contract checks against a transaction
/// sender: `BigUint(sender.bytes) % BN254_MOD`.
pub fn address_field(address: &[u8; 32]) -> Fr {
    Fr::from_be_bytes_mod_order(address)
}

pub fn nullifier(owner_secret_preimage: Fr, leaf: Fr) -> Fr {
    t3::permutation(&[Fr::from(DOMAIN_NULLIFIER), owner_secret_preimage, leaf])[0]
}

pub fn node(left: Fr, right: Fr) -> Fr {
    avm_poseidon2::hash(left, right)
}

/// Roots of empty subtrees of height 0, 1, ... `MERKLE_DEPTH - 1`.
///
/// `zeros[0]` is an empty leaf; `zeros[level]` is the root of a subtree
/// containing `2^level` empty leaves.
pub fn zero_subtree_roots() -> Vec<Fr> {
    let mut zeros = Vec::with_capacity(MERKLE_DEPTH);
    zeros.push(Fr::from(0));
    for level in 1..MERKLE_DEPTH {
        let previous = zeros[level - 1];
        zeros.push(node(previous, previous));
    }
    zeros
}

/// Build all non-empty tree levels from a list of leaves.
///
/// The leaves are padded with zero leaves to the next power of two. Levels
/// beyond the returned vector are implicit empty subtrees.
pub fn merkle_levels(leaves: &[Fr]) -> Vec<Vec<Fr>> {
    let mut padded_len = 1;
    while padded_len < leaves.len() {
        padded_len <<= 1;
    }

    let mut level = leaves.to_vec();
    level.resize(padded_len, Fr::from(0));

    let mut levels = vec![level];
    while levels.last().map_or(0, Vec::len) > 1 {
        let previous = levels.last().expect("tree has a level");
        let next = previous
            .chunks_exact(2)
            .map(|pair| node(pair[0], pair[1]))
            .collect();
        levels.push(next);
    }

    levels
}

pub fn merkle_path(levels: &[Vec<Fr>], leaf_index: usize) -> [Fr; MERKLE_DEPTH] {
    if levels.is_empty() {
        return [Fr::from(0); MERKLE_DEPTH];
    }

    let zeros = zero_subtree_roots();
    let mut path = [Fr::from(0); MERKLE_DEPTH];

    for level in 0..MERKLE_DEPTH {
        let sibling = (leaf_index >> level) ^ 1;

        path[level] = levels
            .get(level)
            .and_then(|nodes| nodes.get(sibling))
            .copied()
            .unwrap_or(zeros[level]);
    }

    path
}

pub fn root_from_path(leaf: Fr, path: &[Fr; MERKLE_DEPTH], leaf_index: usize) -> Fr {
    let mut current = leaf;

    for level in 0..MERKLE_DEPTH {
        let sibling = path[level];
        current = if (leaf_index >> level) & 1 == 1 {
            node(sibling, current)
        } else {
            node(current, sibling)
        };
    }

    current
}

pub fn merkle_root(levels: &[Vec<Fr>]) -> Fr {
    let leaf = levels
        .first()
        .and_then(|nodes| nodes.first())
        .copied()
        .unwrap_or_else(|| Fr::from(0));
    let path = merkle_path(levels, 0);
    root_from_path(leaf, &path, 0)
}

/// Format a field element as a minimal, big-endian hex string.
pub fn field_to_hex(value: Fr) -> String {
    use ark_ff::{BigInteger, PrimeField};

    let bytes = value.into_bigint().to_bytes_be();
    let first_nonzero = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len());

    let mut output = String::from("0x");
    for byte in &bytes[first_nonzero..] {
        write!(output, "{byte:02x}").expect("writing to String cannot fail");
    }

    if output == "0x" {
        output.push('0');
    }
    output
}

pub fn format_field(value: Fr) -> String {
    format!("\"{}\"", field_to_hex(value))
}

pub fn format_field_array(values: &[Fr]) -> String {
    let values = values
        .iter()
        .map(|value| format_field(*value))
        .collect::<Vec<_>>()
        .join(", ");
    format!("[{values}]")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merkle_path_round_trips() {
        let leaves = (0..5).map(Fr::from).collect::<Vec<_>>();
        let levels = merkle_levels(&leaves);
        let root = merkle_root(&levels);

        for (leaf_index, leaf) in leaves.iter().enumerate() {
            let path = merkle_path(&levels, leaf_index);
            assert_eq!(root_from_path(*leaf, &path, leaf_index), root);
        }
    }

    #[test]
    fn empty_subtree_roots_are_consistent() {
        let zeros = zero_subtree_roots();
        for level in 1..MERKLE_DEPTH {
            assert_eq!(zeros[level], node(zeros[level - 1], zeros[level - 1]));
        }
    }
}
