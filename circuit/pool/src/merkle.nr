use crate::avm_poseidon2;

pub global MERKLE_DEPTH: u32 = 20;

// Recompute a Merkle root from a leaf, its authentication path, and the leaf
// index. Index bit 0 selects the level-0 sibling, and so on.
pub fn root(leaf: Field, path: [Field; MERKLE_DEPTH], leaf_index: Field) -> Field {
    let bits = leaf_index.to_le_bits::<MERKLE_DEPTH>();
    let mut current = leaf;

    for i in 0..MERKLE_DEPTH {
        let (left, right) = if bits[i] {
            (path[i], current)
        } else {
            (current, path[i])
        };
        current = avm_poseidon2::hash(left, right);
    }

    current
}
