# ProveKit 1.0.3 privacy-pool UTXO demo

A Cargo workspace containing:

- `circuit/` — a Noir workspace with generic spend logic and a 2-in / 2-out entry point.
- `host/` — a Rust binary that generates a sample witness, proves, verifies, and
  prints the public inputs using ProveKit 1.0.3.

## Circuit

The circuit is split into a reusable generic spend function and concrete entry
point packages:

```text
circuit/
  Nargo.toml          # Noir workspace
  spend/              # generic spend<IN, OUT> library
  spend_2x2/          # 2-in / 2-out entry point
```

`main` cannot be generic in Noir, so each supported input/output shape gets a
small wrapper package that fixes the array sizes and public-input layout. Add a
new package to `circuit/Nargo.toml` and compile it separately to support another
shape.

Each UTXO is a note commitment:

```text
owner_address  = Poseidon2::t3([DOMAIN_OWNER, spend_secret, 0])[0]
note_leaf = Poseidon2::t4([DOMAIN_NOTE, owner_address, amount, blinding])[0]
```

For an input note, `owner_address` belongs to the sender. For an output note, it is
the receiver's address. Spending an input proves knowledge of
`spend_secret`, which remains a private signal.

Merkle nodes use the AVM `poseidon2 BN254t2` construction so the same roots can
be computed on-chain: gnark's Poseidon2 width-2 permutation with 6 full and 50
partial rounds, in Merkle-Damgard mode over 32-byte blocks. The Noir
implementation lives in `circuit/spend/src/avm_poseidon2.nr`; it is deliberately
different from the `t3`/`t4` permutations used for notes and nullifiers.

A spend proves all of the following:

1. Both input notes exist in the depth-20 Merkle tree with public `merkle_root`.
2. The prover knows the owner secret for each input note.
3. The two public `nullifiers` are correctly derived:
   ```text
   nullifier = Poseidon2::t3([DOMAIN_NULLIFIER, spend_secret, note_leaf])[0]
   ```
4. The two public `output_leaves` commit to the private receiver, amount, and
   blinding of each output.
5. Value conservation holds:
   ```text
   in_amount[0] + in_amount[1] == out_amount[0] + out_amount[1] + fee
   ```
6. All amounts and the fee are `u64` values.
7. The two input nullifiers are distinct, and the two output leaves differ.

Public inputs are, in order:

```text
merkle_root
nullifiers[0]
nullifiers[1]
output_leaves[0]
output_leaves[1]
fee
```

Amounts, senders, receivers, blinding factors, Merkle paths, and index values
are private. The fee is public.

A proof only prevents double spending together with an application-level
nullifier set: reject any transaction whose nullifier has already been seen.

## Prerequisites

- Rust (the workspace pins the ProveKit crates to `=1.0.3`)
- The ProveKit CLI 1.0.3

If you are using mise:

```sh
mise install
```

Otherwise:

```sh
cargo install provekit-cli --version '=1.0.3' --locked
```

## 1. Generate the sample witness

From the workspace root:

```sh
cargo run --release -p host -- sample-witness
```

This writes `circuit/spend_2x2/Prover.toml` with two input notes at tree
positions 0 and 1, two unrelated note leaves at positions 2 and 3, and an
otherwise empty depth-20 tree.

The sample spends 40 + 60 and creates outputs of 45 + 50 plus a public fee of 5.

## 2. Prepare the circuit keys

```sh
mkdir -p artifacts
provekit-cli prepare circuit --package spend_2x2 \
  --pkp artifacts/utxo.pkp \
  --pkv artifacts/utxo.pkv
```

This compiles the `spend_2x2` package and writes the prover key (`.pkp`) and
verifier key (`.pkv`).

## 3. Prove

```sh
cargo run --release -p host -- prove
```

or with explicit paths:

```sh
cargo run --release -p host -- prove \
  --prover artifacts/utxo.pkp \
  --input circuit/spend_2x2/Prover.toml \
  --out artifacts/utxo-proof.np
```

### Benchmarking proving time

Use the built-in `bench` subcommand to run the prover repeatedly and report
min/median/mean/max wall-clock time:

```sh
cargo run --release -p host -- bench --runs 5 --warmup 1
```

The timed region covers TOML parsing, witness generation, and proving. Loading
the prover key is deliberately outside the timed region.

For single-CPU timing, force one Rayon worker and pin the process to one core:

```sh
taskset -c 3 cargo run --release -p host -- bench --runs 5 --warmup 1 --threads 1
```

`--threads 1` limits ProveKit's Rayon worker pool; `taskset -c 3` additionally
prevents the process from migrating across CPUs. Omit `taskset` if it is not
available on your platform.

For a quick external measurement you can also use `hyperfine`:

```sh
hyperfine --warmup 1 --runs 5 \
  'cargo run --release -p host -- prove'
```

## 4. Verify

```sh
cargo run --release -p host -- verify
```

or:

```sh
cargo run --release -p host -- verify \
  --verifier artifacts/utxo.pkv \
  --proof artifacts/utxo-proof.np
```

## 5. Inspect the public inputs

```sh
cargo run --release -p host -- public-inputs
```

## Witness format

`circuit/spend_2x2/Prover.toml` contains the full private witness and the public values.
The important private fields are:

```text
in_spend_secret[2]        sender spending secrets
in_amount[2]              input amounts (u64)
in_blinding[2]            input note blindings
in_path[2][20]            Merkle authentication paths
in_index[2]               leaf indices

out_receiver_address[2]        receiver addresses
out_amount[2]             output amounts (u64)
out_blinding[2]           output note blindings
```

The public fields are:

```text
merkle_root
nullifiers[2]
output_leaves[2]
fee
```

The Rust host computes the same Poseidon2 note, Merkle, nullifier, and output
leaf values as the Noir circuit. Use `host/src/crypto.rs` as the reference
implementation when building a real tree/witness service.

## Notes

- Use a fresh, high-entropy blinding factor for every note.
- The owner secret must be high entropy; the note commitment is public and a
  low-entropy secret could be brute-forced.
- A real pool must also handle encrypted note delivery so receivers learn the
  openings of their output notes.

## Contract e2e tests

The Algorand contract lives in `algorand/contracts/`. Its end-to-end tests compile
the contract to ARC-56, deploy it to AlgoKit LocalNet, and exercise bootstrap,
spend, nullifier, root, sender, and fee checks through
[`@algosdk/future`](https://github.com/algorandfoundation/algosdk-future-ts).

Start LocalNet once:

```sh
algokit localnet start
```

Then run the tests:

```sh
cd algorand
pnpm install
pnpm test:e2e
```

The test suite compiles the contract itself, so no separate build step is
required. To only produce the ARC-56 artifact:

```sh
pnpm build:contract
```
