use poseidon2;

// Domain separators keep note commitments, ownership keys, nullifiers, and
// Merkle nodes from colliding with one another.
global DOMAIN_OWNER: Field = 1;
global DOMAIN_NOTE: Field = 2;
global DOMAIN_NULLIFIER: Field = 3;

// The address / note owner is derived from the owner's secret. The sender
// never reveals this secret, and the owner's address only appears inside the
// note commitment.
pub fn owner_address(spend_secret: Field) -> Field {
    poseidon2::bn254::permutation::t3([DOMAIN_OWNER, spend_secret, 0])[0]
}

// A note is bound to its owner, amount, and a blinding factor.
//
//   note = H(DOMAIN_NOTE, owner, amount, blinding)
//
// For an input note `owner` is the sender. For an output note `owner` is the
// receiver's address.
pub fn note_leaf(owner: Field, amount: Field, blinding: Field) -> Field {
    poseidon2::bn254::permutation::t4([DOMAIN_NOTE, owner, amount, blinding])[0]
}

// A nullifier is deterministic for a note and can only be produced by someone
// who knows the owner secret. The application must reject a nullifier that has
// already been seen.
pub fn nullifier(spend_secret: Field, leaf: Field) -> Field {
    poseidon2::bn254::permutation::t3([DOMAIN_NULLIFIER, spend_secret, leaf])[0]
}
