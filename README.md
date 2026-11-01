# ProveKit 1.0.3 commitment demo

A Cargo workspace containing:

- `circuit/` — a Noir circuit with a private `value` (plus a private `blinding`
  factor) and a public `commitment`.
- `host/` — a Rust binary that uses the ProveKit 1.0.3 crates to prove and
  verify.

The circuit proves:

```text
commitment = Poseidon2::bn254::permutation::t2([value, blinding])[0]
```

`value` and `blinding` are private witnesses; `commitment` is public. The
blinding factor makes the commitment hiding. Use a fresh, unpredictable
blinding factor per commitment so the public commitment does not leak the
value.

## Prerequisites

- Rust (the workspace pins ProveKit crate versions to `=1.0.3`)
- The ProveKit CLI 1.0.3 for compiling the Noir package:

If you are using mise: `mise install` otherwise:

```sh
cargo install provekit-cli --version '=1.0.3' --locked
```

## 1. Prepare the circuit keys

From the workspace root:

```sh
mkdir -p artifacts
provekit-cli prepare circuit \
  --pkp artifacts/commitment.pkp \
  --pkv artifacts/commitment.pkv
```

This compiles `circuit/` and writes the prover key (`.pkp`) and verifier key
(`.pkv`).

## 2. Prove

```sh
cargo run --release -p host -- prove
```

or with explicit paths:

```sh
cargo run --release -p host -- prove \
  --prover artifacts/commitment.pkp \
  --input circuit/Prover.toml \
  --out artifacts/proof.np
```

## 3. Verify

```sh
cargo run --release -p host -- verify
```

or:

```sh
cargo run --release -p host -- verify \
  --verifier artifacts/commitment.pkv \
  --proof artifacts/proof.np
```

## 4. Inspect the public input

```sh
cargo run --release -p host -- public-inputs --proof artifacts/proof.np
```

The output contains the public `commitment`. The verifier only learns the
commitment, not `value` or `blinding`.

## Sample witness

`circuit/Prover.toml` contains:

```toml
value = 42
blinding = 3735928559
commitment = '0x2ef568a50d121a6c0519a5e4ac5c3b3128e7e6194d68f06b6e5ed759f6872ca2'
```

The commitment is the Poseidon2 permutation of `[42, 3735928559]`. To create a
new commitment, change `value` and `blinding`, then compute the matching
commitment. The `host` crate intentionally does not generate the commitment;
in an application the prover should compute it from the private witness, for
example in Rust or with the same Poseidon2 implementation used by the circuit.
