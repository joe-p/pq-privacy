# ProveKit 1.0.3 privacy-pool UTXO demo

## Protocol Overview

> [!NOTE]
> This section provides an overview of the end-goal state of the protocol. The protocol is a work-in-progress and not all features are implemented.

This is a PQ-resilient privacy protocol that uses ZK SNARKs for preserving privacy.

Each transactions involves two ZK proofs:

1. ProveKit: A Spartan + WHIR-based ZK SNARK
2. UltraHonk: A PLONK-ish ZK SNARK

To transact, the client proves both SNARKs locally and then sends the proofs to a TEE. The TEE verifies the PQ ProveKit proof and then sends a transaction to the Algorand contract. The UltraHonk proof is verified on-chain.

### Why ProveKit

ProveKit was chosen because it is a production-ready framework for PQ SNARKs with very fast proving times. This means it's possible to prove on edge devices without needing to rely or trust a 3rd-party proving service.

### Why UltraHonk

An ECC-based SNARK framework was chosen because ProveKit proofs are too large for blockchain verification, thus we need a blockchain-friendly SNARK framework that can be verified on-chain. This adds redundancy to ProveKit and the TEE while also removing the need to rely on the TEE for trust assumptions. UltraHonk specifically is supported by the same frontend as ProveKit, noir, and also has fast proving times supported on edge device (i.e. WASM and mobile).

### Why TEE

ProveKit proofs are too big to verify on-chain, so we need an off-chain verifier. TEEs help minimize the trust needed in the off-chain service. See more about trust in the following section.

### Trust Assumptions

> [!IMPORTANT]
> This section goes over the trust assumptions in specific entities, not the soundness assumptions of the underlying primitives and software.

#### Trust Assumptions Before Q-Day

While we can still assume ECC is not broken, this protocol's trust assumptions are based on the [Aztec Ignition universal setup](https://github.com/AztecProtocol/ignition-verification). If you trust that at least one participant was honest during that ceremony, the verifier can be trusted. On-chain verification of the ultrahonk proofs ensure that all transactions are valid without needing to rely on the ProveKit proof or TEE.

It should be noted that even before known q-day the protocol still requires both proofs to verify. This adds redundancy and helps protect against quantum attacks before they are publicly known.

#### Trust Assumptions After Q-Day

If/when ECC is broken we can no longer trust the soundness of UltraHonk. This means a malicious proof could be used to mint tokens out of thin air. At this point, we must rely on the ProveKit proofs. Since the ProveKit verification is done in the TEE, the trust assumptions of the protocol shift to the trust assumptions of the TEE. The two parties we must trust for TEEs are the hardware manufacturers that hold the attestation keys (i.e. Intel/AMD) and anyone that has physical access to the hardware (i.e. datacenters). This specific protocol uses Phala. More information about Phala trust verification can be seen here: <https://docs.phala.com/phala-cloud/attestation/trust-center-verification>.

##### TEE PQ Assumption

It should be noted that TEEs today are NOT PQ-secure. The underlying assumption of this protocol is that by the time ECC is broken the TEE attestation processes used will be PQ-secure. This also means that TEE verification must happen off-chain.

Intel's next Xeon generation will have PQ TDX attestation and Intel has committed to fully PQC by 2029 ([source](https://community.intel.com/t/post-quantum-signatures-for-sgx-tdx-dcap-attestation-planned-and-when/144115/2))

## Circuits

The circuits are split into reusable generic functions and concrete entry point
packages:

```text
circuit/
  Nargo.toml          # Noir workspace
  pool/               # generic note/Merkle/spend/deposit/withdraw library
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
owner_hash  = Poseidon2::t3([DOMAIN_OWNER, owner_secret_preimage, 0])[0]
note_commitment = Poseidon2::t8([
  DOMAIN_NOTE, owner_hash, amount, blinding, owner_chain_address, 0, 0, 0,
])[0]
```

For an input note, `owner_hash` commits to the sender's
`owner_secret_preimage`. For an output note, it is the receiver's `owner_hash`,
so the receiver learns the opening out of band. Spending an input proves
knowledge of `owner_secret_preimage`, which remains a private signal.

`owner_chain_address` is the 32-byte Algorand address authorized to spend the
note, interpreted as a big-endian integer and reduced modulo the BN254 modulus.
It is private when the note is created and revealed as a public input when the
note is spent, so a note cannot be redirected to a different address after the
fact. The width-8 permutation is used because the Noir poseidon2 package has no
width-5 permutation; the trailing slots are zero padding.

An `owner_chain_address` of zero is the Algorand zero address and means the note
opts out of on-chain address binding. Such notes can only be protected by the
zero-knowledge proof, since the contract has no address to check the spend
against.

Merkle nodes use the AVM `poseidon2 BN254t2` construction so the same roots can
be computed on-chain: gnark's Poseidon2 width-2 permutation with 6 full and 50
partial rounds, in Merkle-Damgard mode over 32-byte blocks. The Noir
implementation lives in `circuit/pool/src/avm_poseidon2.nr`; it is deliberately
different from the `t3`/`t4` permutations used for notes and nullifiers.

### Spend

A spend proves all of the following:

1. Each input note exists in the depth-20 Merkle tree at its public
   `utxo_roots[i]`. Inputs may use different roots, so notes created in
   different tree epochs can be spent together.
2. The prover knows the owner secret preimage for each input note.
3. The two public `nullifiers` are correctly derived:

   ```text
   nullifier = Poseidon2::t3([DOMAIN_NULLIFIER, owner_secret_preimage, note_commitment])[0]
   ```

4. The two public `utxo_leaves` commit to the private owner hash, amount,
   blinding, and owner chain address of each output.
5. Both input notes committed to the public `owner_chain_address`, which is the
   address revealed by spending them.
6. Value conservation holds:

   ```text
   in_amount[0] + in_amount[1] == out_amount[0] + out_amount[1] + fee
   ```

7. All amounts and the fee are `u64` values.
8. The two input nullifiers are distinct, and the two output leaves differ.

Public inputs are, in order:

```text
utxo_roots[0]
utxo_roots[1]
nullifiers[0]
nullifiers[1]
utxo_leaves[0]
utxo_leaves[1]
fee
owner_chain_address
```

`owner_chain_address` is a single value for the whole spend, so all input notes
must have been created with the same one. The Algorand contract binds it to the
sender of the grouped authorization payment; see the contract section below.

### Deposit

A deposit has no input notes. It creates one output note whose amount equals the
public deposit amount:

```text
note_commitment == Poseidon2::t8([
  DOMAIN_NOTE, owner_hash, deposit_amount, blinding, owner_chain_address, 0, 0, 0,
])[0]
```

The owner hash, blinding factor, and owner chain address stay private, while
`utxo_leaf` and `deposit_amount` are public. This proves that the commitment
appended to the tree really represents the deposited amount. The owner chain
address is only revealed later, when the deposited note is spent.

Public inputs are:

```text
utxo_leaf
deposit_amount
```

The `deposit` package is a one-note deposit. The generic `deposit<OUT>` function
in `circuit/pool/src/lib.nr` also supports multiple output notes whose amounts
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
big-endian `u64` limbs, which binds the payout destination to the proof. The
change note commits to its own, private owner chain address; the circuit does not
require it to be the same address that is spending the inputs.

Public inputs are, in order:

```text
utxo_roots[0]
utxo_roots[1]
nullifiers[0]
nullifiers[1]
utxo_leaf
withdraw_recipient[0]
withdraw_recipient[1]
withdraw_recipient[2]
withdraw_recipient[3]
withdraw_amount
fee
owner_chain_address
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
public inputs (8 words for `spend_2x2`, 2 for `deposit`, 12 for `withdraw`).

For faster off-chain proving, use `BB_VERIFIER_TARGET=noir-recursive` to select
the Poseidon2 transcript. Solidity verifier generation is skipped for non-EVM
targets.

The generated Solidity is Barretenberg's standard EVM UltraHonk verifier. It is
emitted as-is; compiling it with the experimental Algorand Solidity compiler is
out of scope for this script.

Generated files under `artifacts/ultrahonk/` are ignored by git. The existing
ProveKit workflow and `artifacts/*.pkp`/`*.pkv` files are untouched.

## Witness format

`circuit/spend_2x2/Prover.toml` contains the full private witness and the public
values. The important private fields are:

```text
in_owner_secret_preimage[2]  owner secret preimages
in_amount[2]                 input amounts (u64)
in_blinding[2]               input note blindings
in_path[2][20]               Merkle authentication paths
in_leaf_index[2]             leaf indices

out_owner_hash[2]            output note owner hashes
out_amount[2]                output amounts (u64)
out_blinding[2]              output note blindings
out_owner_chain_address[2]   output note owner chain addresses (BN254 fields)
```

The public fields are:

```text
utxo_roots[2]
nullifiers[2]
utxo_leaves[2]
fee
owner_chain_address
```

`owner_chain_address` is the address committed into the input notes, revealed by
spending them. The sample witness derives it from the 32-byte public key of the
Algorand address `ITU42VFZJOCFBPENA5WXGJW4NAXKRJAHQEU5MUQLGLLZOSNFQ2K24N3UR4`;
the host functions in `host/src/crypto.rs` reduce real Algorand addresses the same
way.

`utxo_roots[i]` is the root the `i`-th input was proven against. The two
roots may differ when the inputs come from different tree epochs.

`circuit/deposit/Prover.toml` contains the private
`out_owner_hash`, `out_amount`, `out_blinding`, and `out_owner_chain_address`,
plus the public `utxo_leaf` and `deposit_amount`.

`circuit/withdraw/Prover.toml` uses the same input-note and `owner_chain_address`
fields as the spend, plus a private change note (`out_owner_hash`,
`out_amount`, `out_blinding`, `out_owner_chain_address`) and the public `utxo_leaf`,
`withdraw_recipient`, `withdraw_amount`, and `fee`.

The Rust host computes the same Poseidon2 note, Merkle, nullifier, and UTXO leaf
values as the Noir circuits. Use `host/src/crypto.rs` as the reference
implementation when building a real tree/witness service.

## Contract

The Algorand contract in `algorand/contracts/privacy_pool.algo.ts` exposes:

```text
bootstrap(teeSenders)
rotateTeeSender(newTeeSender)
deposit(payment, utxoLeaf)
sealEpoch()
spend(utxoRoots, rootEpochs, poolFee, nullifiers, utxoLeaves, utxoOwnerChainAddress, utxoOwnerChainAddressTxn)
withdraw(utxoRoots, rootEpochs, poolFee, nullifiers, utxoLeaves, utxoOwnerChainAddress, utxoOwnerChainAddressTxn, recipient, withdrawAmount)
```

The authorized TEE senders are stored separately from the app creator and are
supplied as an argument to `bootstrap(teeSenders)`. They can be any accounts, not
necessarily the creator. The current sender can rotate itself with
`rotateTeeSender` without recreating the app or changing ownership. All other
state-changing methods require the current sender. The contract does not verify
zk proofs on-chain; the sender (the verifier/relayer account) validates the
proof first and then submits only the verified public inputs.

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
- `spend` and `withdraw` take `utxoOwnerChainAddress`, the address the proof
  reveals from the input notes, and `utxoOwnerChainAddressTxn`, a grouped
  transaction whose sender must be that address. The contract reduces the
  sender's 32-byte address modulo the BN254 modulus and compares, so the address
  binding is enforced on-chain and not only by the verifier. A zero
  `utxoOwnerChainAddress` skips the check and leaves the note protected by the
  proof alone; any transaction may be passed as `utxoOwnerChainAddressTxn` in
  that case.

Roots from the current epoch are checked against the recent-root cache. Roots
from older epochs are checked against the final root stored in that epoch's box,
so rotating the tree never makes unspent notes unspendable.

## Notes

- Use a fresh, high-entropy blinding factor for every note.
- The owner secret preimage must be high entropy; the note commitment is public
  and a low-entropy secret could be brute-forced.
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
`generated/PrivacyPoolClient.ts` client is built with the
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
