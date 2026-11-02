use poseidon2;

pub global DEPTH: u32 = 20;

// Recompute a Merkle root from a leaf, its authentication path, and the leaf
// index. Index bit 0 selects the level-0 sibling, and so on.
pub fn root(leaf: Field, path: [Field; DEPTH], index: Field) -> Field {
    let bits = index.to_le_bits::<DEPTH>();
    let mut current = leaf;

    for i in 0..DEPTH {
        let (left, right) = if bits[i] {
            (path[i], current)
        } else {
            (current, path[i])
        };
        current = poseidon2::bn254::permutation::t3([left, right, 0])[0];
    }

    current
}
