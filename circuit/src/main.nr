use poseidon2;

// Proves knowledge of the private `value` (and its blinding factor) whose
// Poseidon2 commitment is the public `commitment`.
//
// The commitment is:
//
//     commitment = Poseidon2::bn254::permutation::t2([value, blinding])[0]
//
// `value` and `blinding` are private inputs because they are not marked
// `pub`. `commitment` is a public input because it is marked `pub`.
fn main(value: Field, blinding: Field, commitment: pub Field) {
    let expected = poseidon2::bn254::permutation::t2([value, blinding])[0];
    assert(expected == commitment, "commitment does not match");
}
