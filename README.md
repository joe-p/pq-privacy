# ProveKit 1.0.3 privacy-pool UTXO demo

A Cargo workspace containing:

- `circuit/` — a Noir workspace with reusable spend, deposit, and withdrawal
  logic plus concrete entry points.
- `host/` — a Rust binary that generates sample witnesses, proves, verifies, and
  prints the public inputs using ProveKit 1.0.3.
- `algorand/` — a Puya TypeScript UTXO state contract and LocalNet e2e tests.
- `scripts/ultrahonk.sh` — an optional Barretenberg UltraHonk build/prove path
  that also emits Solidity verifiers and a staged AVM verifier tested on
  LocalNet. It does not use or change the ProveKit
  artifacts.

## Circuits

The circuits are split into reusable generic functions and concrete entry point
packages:

```text
circuit/
  Nargo.toml          # Noir workspace
  spend/              # generic spend/deposit/withdraw library
  spend_2x2/          # 2-in / 2-out private transfer
  deposit/            # 0-in / 1-out deposit
  withdraw/           # 2-in / 1-out withdrawal (one change note)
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

### Spend

A spend proves all of the following:

1. Each input note exists in the depth-20 Merkle tree at its public
   `merkle_roots[i]`. Inputs may use different roots, so notes created in
   different tree epochs can be spent together.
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
merkle_roots[0]
merkle_roots[1]
nullifiers[0]
nullifiers[1]
output_leaves[0]
output_leaves[1]
fee
```

### Deposit

A deposit has no input notes. It creates one output note whose amount equals the
public deposit amount:

```text
note_leaf == Poseidon2::t4([DOMAIN_NOTE, receiver, deposit_amount, blinding])[0]
```

The receiver address and blinding factor stay private, while `output_leaf` and
`deposit_amount` are public. This proves that the commitment appended to the tree
really represents the deposited amount.

Public inputs are:

```text
output_leaf
deposit_amount
```

The `deposit` package is a one-note deposit. The generic `deposit<OUT>` function
in `circuit/spend/src/lib.nr` also supports multiple output notes whose amounts
sum to `deposit_amount`.

### Withdrawal

A withdrawal spends two input notes exactly like a spend, but part of their value
leaves the pool to a public recipient. The remaining value becomes one change
note in the tree:

```text
in_amount[0] + in_amount[1]
  == change_amount + withdraw_amount + fee
```

Set `change_amount` to zero to withdraw the full remaining balance. The public
`withdraw_recipient` is the recipient's 32-byte Algorand address encoded as four
big-endian `u64` limbs, which binds the payout destination to the proof.

Public inputs are, in order:

```text
merkle_roots[0]
merkle_roots[1]
nullifiers[0]
nullifiers[1]
output_leaf
withdraw_recipient[0]
withdraw_recipient[1]
withdraw_recipient[2]
withdraw_recipient[3]
withdraw_amount
fee
```

Amounts, senders, receivers, change-note blindings, Merkle paths, and index
values are private. The withdrawal amount and fee are public.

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

## 1. Generate the sample witnesses

From the workspace root:

```sh
cargo run --release -p host -- sample-witness
cargo run --release -p host -- sample-deposit-witness
cargo run --release -p host -- sample-withdraw-witness
```

These write `circuit/spend_2x2/Prover.toml`, `circuit/deposit/Prover.toml`, and
`circuit/withdraw/Prover.toml`. The spend and withdrawal samples use the same
depth-20 tree: input notes live at positions 0 and 1, with unrelated notes at
positions 2 and 3.

The sample spend spends 40 + 60 and creates outputs of 45 + 50 plus a public fee
of 5. The sample deposit creates a note worth 25. The sample withdrawal spends
40 + 60, withdraws 70, pays a fee of 5, and creates a 25 change note.

## 2. Prepare the circuit keys

```sh
mkdir -p artifacts
provekit-cli prepare circuit --package spend_2x2 \
  --pkp artifacts/utxo.pkp \
  --pkv artifacts/utxo.pkv
provekit-cli prepare circuit --package deposit \
  --pkp artifacts/deposit.pkp \
  --pkv artifacts/deposit.pkv
provekit-cli prepare circuit --package withdraw \
  --pkp artifacts/withdraw.pkp \
  --pkv artifacts/withdraw.pkv
```

This compiles each package and writes its prover key (`.pkp`) and verifier key
(`.pkv`).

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

cargo run --release -p host -- prove \
  --prover artifacts/deposit.pkp \
  --input circuit/deposit/Prover.toml \
  --out artifacts/deposit-proof.np

cargo run --release -p host -- prove \
  --prover artifacts/withdraw.pkp \
  --input circuit/withdraw/Prover.toml \
  --out artifacts/withdraw-proof.np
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

or choose the verifier and proof explicitly:

```sh
cargo run --release -p host -- verify \
  --verifier artifacts/deposit.pkv \
  --proof artifacts/deposit-proof.np

cargo run --release -p host -- verify \
  --verifier artifacts/withdraw.pkv \
  --proof artifacts/withdraw-proof.np
```

## 5. Inspect the public inputs

```sh
cargo run --release -p host -- public-inputs --proof artifacts/withdraw-proof.np
```

## Alternative backend: UltraHonk

The circuits are standard Noir/ACIR, so they can also be proved with Aztec's
Barretenberg backend instead of ProveKit. This path does not use the ProveKit
keys or Rust host; it compiles and executes the same `circuit/` workspace with
Nargo and feeds the artifacts to `bb`.

Install a compatible toolchain:

```sh
bbup -v 6.0.0
```

Then build and prove everything:

```sh
./scripts/ultrahonk.sh all
```

or use the mise task:

```sh
mise run ultrahonk
```

The script picks up every `type = "bin"` package in `circuit/` and writes to
`artifacts/ultrahonk/<package>/`:

```text
vk
vk_hash
proof
public_inputs
Verifier.sol
```

Individual steps are also available:

```sh
./scripts/ultrahonk.sh build                 # nargo compile + execute
./scripts/ultrahonk.sh prove spend_2x2       # build, write vk, prove
./scripts/ultrahonk.sh verify spend_2x2
./scripts/ultrahonk.sh solidity spend_2x2    # write Verifier.sol from vk
./scripts/ultrahonk.sh clean                 # remove artifacts/ultrahonk
```

By default `BB_VERIFIER_TARGET=evm`, which uses the keccak transcript so the
proof matches the generated Solidity verifier. The generated contract exposes:

```solidity
verify(bytes calldata proof, bytes32[] calldata publicInputs)
```

`proof` is the binary file written by `bb`, and `publicInputs` is the sequence
of 32-byte words in `public_inputs`. For the EVM target the pairing-point data
is carried inside `proof`, so the Solidity call only needs the circuit's actual
public inputs (7 words for `spend_2x2`, 2 for `deposit`, 11 for `withdraw`).

For faster off-chain proving, use `BB_VERIFIER_TARGET=noir-recursive` to select
the Poseidon2 transcript. Solidity verifier generation is skipped for non-EVM
targets.

The generated Solidity is Barretenberg's standard EVM UltraHonk verifier. The
script can optionally feed it to the experimental Algorand Solidity compiler
(`puya-sol`) as described below.

### AVM compilation

If `puya-sol` and its `puya` backend are available, the same script can compile
the generated verifier to AVM.

The straightforward build is useful for inspection, but its single approval
program is about **28 KB**, over the AVM's **16 KiB** limit:

```sh
./scripts/ultrahonk.sh avm
mise run ultrahonk-avm
```

For a deployable split build:

```sh
./scripts/ultrahonk.sh avm-split
mise run ultrahonk-avm-split
```

`avm-split` automatically post-processes `Verifier.sol` with
`scripts/split_honk_verifier.py`:

1. makes `ZKTranscriptLib.loadProof` external so the transcript library can be
   linked out;
2. strips custom-error arguments from `require(...)` calls to reduce bytecode;
3. compiles with `--delegatable --link-library RelationsLib
   --link-library ZKTranscriptLib`, producing three apps.

Example sizes for `deposit`:

| Program | Approval bytes |
|---|---:|
| `HonkVerifier` | 16,252 |
| `HonkVerifier__runtime` | 16,099 |
| `RelationsLib` | 14,297 |
| `RelationsLib__runtime` | 14,342 |
| `ZKTranscriptLib` | 7,072 |
| `ZKTranscriptLib__runtime` | 7,122 |

`spend_2x2` and `withdraw` produce 16,256 and 16,255-byte main programs. All are
under 16 KiB, though the main program has only ~130 bytes of headroom.

#### Comparison with EVM bytecode

For reference, deployed `HonkVerifier` bytecode sizes from solc 0.8.30
(standard pipeline; `--via-ir` fails with "stack too deep" on this verifier):

| Package | No optimizer | Optimizer (`runs=1`) |
|---|---:|---:|
| `deposit` | 24,010 | 17,181 |
| `spend_2x2` | 24,012 | 17,183 |
| `withdraw` | 24,011 | 17,182 |

On EVM, `RelationsLib` and `ZKTranscriptLib` are fully inlined because all
their functions are `internal`. So the numbers above are the whole verifier,
measured against the 24,576-byte EIP-170 limit. Compared with `deposit` on AVM:

| Target | Bytes | Limit |
|---|---:|---|
| EVM, optimized | 17,181 | 24,576 |
| EVM, unoptimized | 24,010 | 24,576 |
| AVM, single program (`avm`) | 28,089 | 16,384 (over) |
| AVM, split total (`avm-split`, 3 apps) | 37,621 | 16,384 per app |

The single AVM program is about 1.6× the optimized EVM bytecode. The split
build is about 2.2× in total because each library app duplicates shared code and
ABI encoding/decoding.

Deployment is now multi-app: deploy `RelationsLib` and `ZKTranscriptLib` first,
then deploy `HonkVerifier` with the `TMPL_LIB_RelationsLib` and
`TMPL_LIB_ZKTranscriptLib` template values set to the two library app IDs.
`options.json` in the output directory lists the template names.

By default the tool paths are:

```text
../../other/puya-sol/build/puya-sol
../../other/puya-sol/puya/.venv/bin/puya
```

Override with `PUYA_SOL_BIN` and `PUYA_BIN` if they live elsewhere. If the Puya
venv is missing, create it from the pinned submodule:

```sh
(cd ../../other/puya-sol/puya && uv sync --frozen)
```

The checked-out `puya-sol` build crashes in `--delegatable` (both `avm-split`
and `avm-staged`) when translating a library with an external function. `scripts/patches/puya-sol-avm-split.patch`
contains the one-file fix (skip the EVM storage runtime for pure libraries).
Apply it and rebuild:

```sh
(cd ../../other/puya-sol
 git apply /path/to/pq-privacy/scripts/patches/puya-sol-avm-split.patch
 cmake --build build -j8)
```

Outputs go to `artifacts/ultrahonk/<package>/avm/` and
`artifacts/ultrahonk/<package>/avm-split/` respectively, including TEAL, ARC-56,
bytecode, `options.json`, and `artifact-manifest.json`.

The split build only fits the program-size limit; it cannot verify a proof.
The proof (7,232 bytes for `deposit`, 8,768 for `spend_2x2`/`withdraw`) is over
the 4,096-byte AVM value and argument limits, the linked libraries pass the
12 KiB parsed proof and the ~3 KiB transcript through ABI arguments and return
logs (capped at 4,096 and 1,024 bytes), and the verifier's ~400 field
inversions alone cost millions of opcodes. The staged build below is the one
that verifies on-chain.

### Staged AVM verifier

```sh
./scripts/ultrahonk.sh avm-staged
mise run ultrahonk-avm-staged
```

`avm-staged` keeps Barretenberg's generated verification key and libraries
(`FrLib`, `ZKTranscriptLib`, `RelationsLib`, ...) unchanged and replaces its
`BaseZKHonkVerifier`/`HonkVerifier` contracts with
`scripts/avm/HonkVerifierAvm.sol` (spliced in by
`scripts/avm_honk_verifier.py`, which refuses a generated layout it was not
written against). The verification math is Barretenberg's, adapted to the AVM:

- **State in boxes.** The proof arrives in three calldata chunks and is parsed
  into contract storage; every stage reads and writes storage, so nothing large
  crosses an ABI boundary.
- **One app per stage.** Each stage is a library linked with
  `--link-library`; it runs as a delegate copy against the verifier's storage
  through a `storage` reference. Every program is under 16 KiB (the largest,
  `AvmRelationsLib` with Barretenberg's relations inlined, is 15,114 bytes).
- **Batched inversions.** Every stage inverts all of its field elements with
  one modexp (Montgomery's trick), about 17k opcodes, instead of one each.
  The small-subgroup IPA check also skips the inversions of denominators whose
  Lagrange coefficient is zero (sound because `r^256 != 1` is checked first).
- **One group per call.** Each stage requests its own op-ups (`--ensure-budget`)
  and stays within one group's pooled budget (~185k opcodes).

Verification is a sequence of app calls; resumable stages are repeated until
`stage()` advances, and `verified()` reports the result:

| Call | Work | Opcodes (LOG_N 16) |
|---|---|---:|
| `verifyLoad(proof0, proof1, proof2)` | parse and store the proof | 133k |
| `verifyTranscript(publicInputs)` | Fiat-Shamir transcript | 93k |
| `verifySumcheckRounds(6)` × 3 | public input delta, sumcheck rounds | ≤ 109k |
| `verifySumcheckRelations()` | relation accumulation, final sumcheck check | 52k |
| `verifyShpleminiPrepare()` | Shplemini MSM scalars | 149k |
| `verifyConsistency(80)` × 2 | small-subgroup IPA consistency | ≤ 128k |
| `verifyMsm(20)` × 3 | batch MSM | ≤ 130k |
| `verifyFinalize()` | pairing check | 41k |

`deposit` (LOG_N 12) needs 11 calls; `spend_2x2` and `withdraw` need 13. Each
call is grouped with zero-fee padding app calls for box I/O quota and pays for
its op-up inner transactions.

The verifier holds one verification at a time: `verifyLoad` starts over, and a
failed check reverts its call and leaves the stage where it was.

The LocalNet test deploys the six stage libraries and the verifier, verifies the
real proof, and checks that a tampered proof and mismatched public inputs are
rejected:

```sh
./scripts/ultrahonk.sh prove deposit
./scripts/ultrahonk.sh avm-staged deposit
algokit localnet start
cd algorand
pnpm test:honk                          # deposit
HONK_PACKAGE=withdraw pnpm test:honk    # any built package
```

`algorand/test/delegatable.ts` deploys `--delegatable` apps the way puya-sol's
own harness does: a fresh creator creates the app, publishes its runtime program
into the `__cp_$delegate` box, and is then rekeyed to the app.

Generated files under `artifacts/ultrahonk/` are ignored by git. The existing
ProveKit workflow and `artifacts/*.pkp`/`*.pkv` files are untouched.

## Witness format

`circuit/spend_2x2/Prover.toml` contains the full private witness and the public
values. The important private fields are:

```text
in_spend_secret[2]        sender spending secrets
in_amount[2]              input amounts (u64)
in_blinding[2]            input note blindings
in_path[2][20]            Merkle authentication paths
in_index[2]               leaf indices

out_receiver_address[2]   receiver addresses
out_amount[2]             output amounts (u64)
out_blinding[2]           output note blindings
```

The public fields are:

```text
merkle_roots[2]
nullifiers[2]
output_leaves[2]
fee
```

`merkle_roots[i]` is the root the `i`-th input was proven against. The two
roots may differ when the inputs come from different tree epochs.

`circuit/deposit/Prover.toml` contains the private
`out_receiver_address`, `out_amount`, and `out_blinding`, plus the public
`output_leaf` and `deposit_amount`.

`circuit/withdraw/Prover.toml` uses the same input-note fields as the spend,
plus a private change note (`out_receiver_address`, `out_amount`,
`out_blinding`) and the public `output_leaf`, `withdraw_recipient`,
`withdraw_amount`, and `fee`.

The Rust host computes the same Poseidon2 note, Merkle, nullifier, and output
leaf values as the Noir circuits. Use `host/src/crypto.rs` as the reference
implementation when building a real tree/witness service.

## Contract

The Algorand contract in `algorand/contracts/utxo_state.algo.ts` exposes:

```text
createApplication(sender)
assertSender()
rotateSender(newSender)
deposit(payment, outputLeaf)
sealEpoch()
spend(utxoRoots, utxoEpochs, utxoFees, nullifiers, outs)
withdraw(utxoRoots, utxoEpochs, utxoFees, nullifiers, outs, recipient, withdrawAmount)
```

The authorized sender is stored separately from the app creator and is supplied
as an argument to `createApplication(sender)`. It can be any account, not necessarily the
creator. The current sender can rotate it with `rotateSender` without recreating
the app or changing ownership. All other state-changing methods require the
current sender. The contract does not verify zk proofs on-chain; the sender (the
verifier/relayer account) validates the proof first and then submits only the
verified public inputs.

- `deposit` reads the deposit amount from the grouped payment, checks that the payment goes to the app, then appends the deposit commitment to the tree.
- `sealEpoch` seals the current tree as an epoch and starts a fresh tree. It is
  normally triggered automatically when the tree fills, but the current sender
  can also seal a partial epoch.
- `spend` validates one authenticated root and epoch per input, records
  nullifiers, and appends output commitments. Because each input carries its own
  root, a single spend can combine notes from different epochs.
- `withdraw` validates one authenticated root and epoch per input, records
  nullifiers, appends change commitments, checks that the app retains its box
  minimum balance, and pays `withdrawAmount` to `recipient` with an inner
  payment.
- `spend` and `withdraw` use the public fee to cover nullifier box MBR, then pass
  any excess to the existing grouped fee-coverage helper. A sender with no ALGO
  can therefore submit these calls when the next transaction in the group is a
  zero-amount payment back to the app.

Roots from the current epoch are checked against the recent-root cache. Roots
from older epochs are checked against the final root stored in that epoch's box,
so rotating the tree never makes unspent notes unspendable.

## Notes

- Use a fresh, high-entropy blinding factor for every note.
- The owner secret must be high entropy; the note commitment is public and a
  low-entropy secret could be brute-forced.
- A real pool must also handle encrypted note delivery so receivers learn the
  openings of their output notes.
- Deposits are not spendable until their note commitment has been appended to
  the tree and the receiver knows the note opening.

## Contract e2e tests

The Algorand contract lives in `algorand/contracts/`. Its end-to-end tests compile
the contract to ARC-56, deploy it to AlgoKit LocalNet, and exercise bootstrap,
deposit, spend, withdrawal, nullifier, root, sender rotation, balance, and fee
checks through [`@algosdk/future`](https://github.com/algorandfoundation/algosdk-future-ts).
Tests create the app with a zero-ALGO sender and use the app-paid grouped fee
path for spends and withdrawals.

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

The test suite compiles the contract and regenerates the typed ARC-56 client
before running, so no separate build step is required. The generated
`generated/UtxoStateClient.ts` client is built with the
[`@algosdk/typed-client-generator`](https://github.com/algorandfoundation/algosdk-future-ts/tree/main/packages/generator)
(`algosdk-future`) CLI.

To only produce the ARC-56 artifact:

```sh
pnpm build:contract
```

To compile the contract and regenerate the typed client without running tests:

```sh
pnpm build:client
```
