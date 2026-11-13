use poseidon2;

// Domain separators keep note commitments, ownership keys, nullifiers, and
// Merkle nodes from colliding with one another.
global DOMAIN_OWNER: Field = 1;
global DOMAIN_NOTE: Field = 2;
global DOMAIN_NULLIFIER: Field = 3;

// The note owner is derived from the owner's secret preimage. The sender never
// reveals this preimage, and the owner only appears inside the note commitment
// as this hash. It is deliberately not an Algorand address: `owner_chain_address`
// is the address, `owner_hash` is a commitment to the private secret preimage.
pub fn owner_hash(owner_secret_preimage: Field) -> Field {
    poseidon2::bn254::permutation::t3([DOMAIN_OWNER, owner_secret_preimage, 0])[0]
}

// A note is bound to its owner, amount, blinding factor, and the Algorand chain
// address that is authorized to spend it. The result is the note commitment
// stored at a Merkle leaf.
//
//   note_commitment = H(DOMAIN_NOTE, owner_hash, amount, blinding, owner_chain_address)
//
// For an input note `owner_hash` is the sender's. For an output note `owner_hash`
// is the receiver's. `owner_chain_address` is the 32-byte Algorand address reduced
// modulo the BN254 modulus; it stays private when the note is created and is
// revealed as a public input when the note is spent. A zero owner chain address
// opts the note out of on-chain address binding.
//
// The permutation is width 8 (`t8`) because the Noir poseidon2 package does not
// expose a width-5 permutation. The remaining slots are zero padding.
pub fn note_commitment(
    owner_hash: Field,
    amount: Field,
    blinding: Field,
    owner_chain_address: Field,
) -> Field {
    poseidon2::bn254::permutation::t8([
        DOMAIN_NOTE,
        owner_hash,
        amount,
        blinding,
        owner_chain_address,
        0,
        0,
        0,
    ])[0]
}

// A nullifier is deterministic for a note and can only be produced by someone
// who knows the owner secret preimage. The application must reject a nullifier
// that has already been seen.
pub fn nullifier(owner_secret_preimage: Field, leaf: Field) -> Field {
    poseidon2::bn254::permutation::t3([DOMAIN_NULLIFIER, owner_secret_preimage, leaf])[0]
}
