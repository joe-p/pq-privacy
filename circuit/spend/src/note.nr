use poseidon2;

// Domain separators keep note commitments, ownership keys, nullifiers, and
// Merkle nodes from colliding with one another.
global DOMAIN_OWNER: Field = 1;
global DOMAIN_NOTE: Field = 2;
global DOMAIN_NULLIFIER: Field = 3;

// The note owner is derived from the owner's secret. The sender never reveals
// this secret, and the owner only appears inside the note commitment as this
// hash. It is deliberately not an Algorand account: `spend_account` is the
// account, `owner_hash` is a commitment to a private spending secret.
pub fn owner_hash(spend_secret: Field) -> Field {
    poseidon2::bn254::permutation::t3([DOMAIN_OWNER, spend_secret, 0])[0]
}

// A note is bound to its owner, amount, blinding factor, and the Algorand
// account that is authorized to spend it.
//
//   note = H(DOMAIN_NOTE, owner, amount, blinding, spend_account)
//
// For an input note `owner` is the sender. For an output note `owner` is the
// receiver's owner hash. `spend_account` is the 32-byte Algorand account reduced
// modulo the BN254 modulus; it stays private when the note is created and is
// revealed as a public input when the note is spent. A zero spend account opts
// the note out of on-chain account binding.
//
// The permutation is width 8 (`t8`) because the Noir poseidon2 package does not
// expose a width-5 permutation. The remaining slots are zero padding.
pub fn note_leaf(owner: Field, amount: Field, blinding: Field, spend_account: Field) -> Field {
    poseidon2::bn254::permutation::t8([DOMAIN_NOTE, owner, amount, blinding, spend_account, 0, 0, 0])[0]
}

// A nullifier is deterministic for a note and can only be produced by someone
// who knows the owner secret. The application must reject a nullifier that has
// already been seen.
pub fn nullifier(spend_secret: Field, leaf: Field) -> Field {
    poseidon2::bn254::permutation::t3([DOMAIN_NULLIFIER, spend_secret, leaf])[0]
}
