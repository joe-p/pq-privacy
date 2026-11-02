use {
    crate::avm_poseidon2,
    provekit_common::FieldElement as Fr,
    std::fmt::Write,
    taceo_poseidon2::bn254::{t3, t4},
};

pub const DEPTH: usize = 20;

pub const DOMAIN_OWNER: u64 = 1;
pub const DOMAIN_NOTE: u64 = 2;
pub const DOMAIN_NULLIFIER: u64 = 3;

pub fn owner_address(spend_secret: Fr) -> Fr {
    t3::permutation(&[Fr::from(DOMAIN_OWNER), spend_secret, Fr::from(0)])[0]
}

pub fn note_leaf(owner: Fr, amount: Fr, blinding: Fr) -> Fr {
    t4::permutation(&[Fr::from(DOMAIN_NOTE), owner, amount, blinding])[0]
}

pub fn nullifier(spend_secret: Fr, leaf: Fr) -> Fr {
    t3::permutation(&[Fr::from(DOMAIN_NULLIFIER), spend_secret, leaf])[0]
}

pub fn node(left: Fr, right: Fr) -> Fr {
    avm_poseidon2::hash(left, right)
}

/// Roots of empty subtrees of height 0, 1, ... `DEPTH - 1`.
///
/// `zeros[0]` is an empty leaf; `zeros[level]` is the root of a subtree
/// containing `2^level` empty leaves.
pub fn zero_subtree_roots() -> Vec<Fr> {
    let mut zeros = Vec::with_capacity(DEPTH);
    zeros.push(Fr::from(0));
    for level in 1..DEPTH {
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

pub fn merkle_path(levels: &[Vec<Fr>], index: usize) -> [Fr; DEPTH] {
    if levels.is_empty() {
        return [Fr::from(0); DEPTH];
    }

    let zeros = zero_subtree_roots();
    let mut path = [Fr::from(0); DEPTH];

    for level in 0..DEPTH {
        let sibling = (index >> level) ^ 1;

        path[level] = levels
            .get(level)
            .and_then(|nodes| nodes.get(sibling))
            .copied()
            .unwrap_or(zeros[level]);
    }

    path
}

pub fn root_from_path(leaf: Fr, path: &[Fr; DEPTH], index: usize) -> Fr {
    let mut current = leaf;

    for level in 0..DEPTH {
        let sibling = path[level];
        current = if (index >> level) & 1 == 1 {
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

        for (index, leaf) in leaves.iter().enumerate() {
            let path = merkle_path(&levels, index);
            assert_eq!(root_from_path(*leaf, &path, index), root);
        }
    }

    #[test]
    fn empty_subtree_roots_are_consistent() {
        let zeros = zero_subtree_roots();
        for level in 1..DEPTH {
            assert_eq!(zeros[level], node(zeros[level - 1], zeros[level - 1]));
        }
    }
}
