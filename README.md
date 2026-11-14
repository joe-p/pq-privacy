# ProveKit 1.0.3 privacy-pool UTXO demo

## Protocol Overview

> [!NOTE]
> This section provides an overview of the end-goal state of the protocol. The protocol is a work-in-progress and not all features are implemented.

This is a PQ-resilient privacy protocol that uses ZK SNARKs for preserving privacy.

Each transactions involves two ZK proofs:

1. ProveKit: A Spartan + WHIR-based ZK SNARK
2. UltraHonk: A PLONK-ish ZK SNARK

To transact, the client proves both SNARKs locally and then sends the proofs to a TEE. The TEE verifies the PQ ProveKit proof and returns a signature attesting to the verification. The UltraHonk proof is verified on-chain.

### Walk Through

#### Step One: Alice Sends Bob UTXO Secrets

In order for Alice to send Bob a transaction, she must be able to transmit UTXO secrets to Bob. The secrets should be encrypted via an encrypted HPKE envelope. To do this, Alice must know Bob's public KEM key. This can be done on-chain (i.e. note field) but should ideally be done off-chain (i.e. Signal or Matrix) to reduce costs and harvest-now-decrypt-later attacks (for example if KEM is weakened).

The recommended KEM is X-Wing, which is hybrid X25519 + ML-KEM (PQ). HPKE allows for flexibility if this recommendation were to ever change.

#### Step Two: Bob Proves Locally

Bob can decrypt the UTXO secrets and use them to generate a proof with both ProveKit and Ultrahonk. Both of these proving systems are designed to prove on edge devices, such as mobile phones and browsers. This means the secrets never need to leave their local device.

In order to generate the proof, Bob's client needs to get the latest merkle tree state so a proof can be generated. This can be done locally or a external service can be used to get the latest tree state. A malciious service could send back an incorrect tree which would result in transaction failures, but never loss of funds or privacy (outside of time + IP logging).

#### Step Three: TEE Attests to ProveKit Verification

Bob's client now sends his ProveKit proof to the TEE service. This does NOT require transmission of any private information. The TEE will return a hybrid signature (currently Ed25519 + ML-DSA65) that attests to this verification

#### Step Four: Call Algorand Contracts

Now with the local ultrahonk proof and TEE-attestation of the ProveKit verification, Bob's client can call the contracts. There are three contracts involved:

- TEE signature verifies lsig: Verifies the signature from the TEE to ensure the ProveKit proof verifies
- Ultrahonk verifier lsig: Verifies the ultrahonk proof
- Pool app: Ensures the above lsigs were called and the utxos haven't already been spent. Adds new UTXOs to the tree and updates the root.

### Sequence Diagram

```mermaid
sequenceDiagram
    actor Alice
    actor Bob
    participant Client as Bob's Local Device
    participant Contracts@{ "type" : "collections" }
    participant TEE
    Note over TEE: Generates PQ ML-DSA65 + Ed25519 keypair<br>One-time TEE attestation
    Alice->Bob: Established communication channel<br>Can be on-chain messages<br>Ideally off-chain (signal, matrix, etc.)
    loop chain follower
        Client-->Contracts: Construct utxo merkle tree
    end
    Alice->>Bob: Encrypted utxo secrets<br>HPKE with PQ hybrid KEM
    Bob->>Client:  utxo secrets<br>(plaintext)
    Note over Client: Prove ZK UTXO spends via ProveKit (PQ) + Ultrahonk (ECC)<br>Secrets never leave client
    Client->>TEE: ProveKit Proof
    Note over TEE: ProveKit verification
    TEE->>Client: ML-DSA65 + Ed25519 signature<br>Attests that the proof verifies
    Client->>Contracts: App call w/ lsigs
    Note over Contracts: Verifies TEE signature<br>Verifies ultrahonk proof<br>Progresses pool state
```

### Key Components

#### ProveKit

ProveKit was chosen because it is a production-ready framework for PQ SNARKs with very fast proving times. This means it's possible to prove on edge devices without needing to rely or trust a 3rd-party proving service.

#### UltraHonk

An ECC-based SNARK framework was chosen because ProveKit proofs are too large for blockchain verification, thus we need a blockchain-friendly SNARK framework that can be verified on-chain. This adds redundancy to ProveKit and the TEE while also removing the need to rely on the TEE for trust assumptions. UltraHonk specifically is supported by the same frontend as ProveKit, noir, and also has fast proving times supported on edge device (i.e. WASM and mobile).

#### TEEs

ProveKit proofs are too big to verify on-chain, so we need an off-chain verifier. TEEs help minimize the trust needed in the off-chain service. See more about trust in the following section.

### Secrets and Addresses

An account is composed of multiple components

| Secret           | Public           | PQ? | Description                                                                          |
| ---------------- | ---------------- | --- | ------------------------------------------------------------------------------------ |
| Spend secret key | Spend public key | No* | Signing key use to generate one-time stealth addresses                               |
| View secret key  | View public key  | Yes | KEM key to share UTXO secrets and stealth address scalar between sender and receiver |
| Owner preimage   | Owner hash       | Yes | Used to protect ECC-based spend keys after Q-day                                     |

\* Today ed25519 stealth keys are used, which is not post-quantum. See section below for more information

#### Stealth Addresses After Q-Day

##### Unspent Ed25519 Stealth Addresses

If ECC is broken, stealth addresses are largely still safe because they are not revealed until spend time. Additionally, the owner preimage + hash are a second PQ factor needed to spend a UTXO. The one exception is that receivers know the stealth address, thus a leaked preimage means that quantum-capable senders can spend utxos they have sent.

##### Post-Quantum Stealth Addresses

Stealth addresses are possible with any scheme that allows key rerandomization. Right now there are two primary groups of PQ schemes that enable re-randomization.

- Dilithium (ML-DSA) variants that enable key rerandomization
- Isogeny-based (i.e. SQISign and PRIMS) variants that enable key rerandomization

These schemes, however, are not quite ready for production use today. A good summary of the blockers for Dilithium-based schemes [from blockstream](https://blog.blockstream.com/lattice-signatures-for-bitcoin):

> The rerandomizable-key construction DilithiumRK turns a parent key into a child key using public information only. The report analyzes three variants, including DilithiumRKS, a variant we propose in which the derivation logic lives entirely in wallet software and the chain sees plain ML-DSA signatures under the stock verifier. None of the three is ready to deploy: two require a verifier that deviates from the standard, our DilithiumRKS still lacks a completed unforgeability proof, and all rest on a network-wide shared matrix, a convention that is formally sound under Module-LWE but concentrates the security of every key on a single instance. We argue that at this stage public-key derivation solutions based on Dilithium are a proof of concept rather than a deployable option.

Isogeny-based crypto in general is still a relatively new field that needs more scrutiny before production use. This is especially true for the bespoke rerandomizaition-capable variants.

Additionally, with the exception of DilithiumRKS which uses the standard Dilithium verification process (which will be supported in AVM v14), none of these scheme have AVM verification opcodes.

### Trust Assumptions

> [!IMPORTANT]
> This section goes over the trust assumptions in specific entities, not the soundness assumptions of the underlying primitives and software.

#### Trust Assumptions Before Q-Day

While we can still assume ECC is not broken, this protocol's trust assumptions are based on the [Aztec Ignition universal setup](https://github.com/AztecProtocol/ignition-verification). If you trust that at least one participant was honest during that ceremony, the verifier can be trusted. On-chain verification of the ultrahonk proofs ensure that all transactions are valid without needing to rely on the ProveKit proof or TEE.

It should be noted that even before known q-day the protocol still requires both proofs to verify. This adds redundancy and helps protect against quantum attacks before they are publicly known.

#### Trust Assumptions After Q-Day

If/when ECC is broken we can no longer trust the soundness of UltraHonk. This means a malicious proof could be used to mint tokens out of thin air. At this point, we must rely on the ProveKit proofs. Since the ProveKit verification is done in the TEE, the trust assumptions of the protocol shift to the trust assumptions of the TEE. The two parties we must trust for TEEs are the hardware manufacturers that hold the attestation keys (i.e. Intel/AMD) and anyone that has physical access to the hardware (i.e. datacenters). This specific protocol uses Phala. More information about Phala trust verification can be seen here: <https://docs.phala.com/phala-cloud/attestation/trust-center-verification>.

##### TEE Attestation Timing

It should be noted that TEE attestation today is NOT PQ-secure. The underlying assumption of this protocol is that the TEE attestation occurred prior to Q-Day. The TEE application is written in such a way that it can self-attest across reboots/firmware updates without using ECC.

#### TEE Diversity

To reduce trust in a single entity for TEE attestation soundness it is recommended to bootstrap the contract with multiple TEEs. This repo currently uses SGX due to accessibility and cost, but other technologies such as Intel TDX, AMD SEV-SNP, and ARM CCA can be used to reduce trust in Intel and SGX specifically.

It should also be noted that Intel's next Xeon generation will have PQ TDX attestation and Intel has committed to fully PQC by 2029 ([source](https://community.intel.com/t/post-quantum-signatures-for-sgx-tdx-dcap-attestation-planned-and-when/144115/2))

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

## Proving backends

The circuits are standard Noir/ACIR, so the same `circuit/` workspace can be
proved with ProveKit or with Aztec's Barretenberg UltraHonk backend. The
UltraHonk path does not use the ProveKit keys or Rust `host`; it compiles and
executes the workspace with Nargo and feeds the artifacts to `bb`.

Install the pinned toolchain:

```sh
bbup -v 6.0.0       # Barretenberg
noirup -v 1.0.0     # nargo
```

The `proving` crate is the unified library for both backends. It exposes one
`Backend` type that can prove, verify, and inspect public inputs with either
UltraHonk or ProveKit. The `ultrahonk` crate contains the UltraHonk-specific
`nargo`/`bb` pipeline used by that library and by the `ultrahonk` CLI.

### Unified proving library

Use `BackendKind::UltraHonk` or `BackendKind::ProveKit` to select a backend, or
set `PROVING_BACKEND=ultrahonk|provekit`. Both backends expose the same
`Backend::prove`, `Backend::verify`, and `Backend::public_inputs` methods.

```text
PROVING_BACKEND         default backend (default: ultrahonk)
PROVEKIT_CLI_BIN        provekit-cli binary (default: provekit-cli on PATH,
                        then ~/.cargo/bin/provekit-cli)
OUT_DIR                 output directory (default: artifacts/<backend>)
```

The ProveKit backend uses `provekit-cli prepare` to compile the circuit and
write its keys, then uses the ProveKit Rust prover and verifier crates to
generate and check proofs. This keeps key preparation on the pinned 1.0.3 CLI
while avoiding a separate `host` process in tests.

### CLI

```sh
cargo run -p ultrahonk -- build                 # nargo compile + execute
cargo run -p ultrahonk -- prove spend_2x2       # build, write vk, prove
cargo run -p ultrahonk -- verify spend_2x2      # bb verify
```

With no package arguments, each command runs on every `type = "bin"` package
in `circuit/`. `build` and `prove` also accept `--input <file.toml>` to execute a
witness other than the package's `Prover.toml`; this is only valid when exactly
one package is selected.

The mise tasks wrap the common cases:

```sh
mise run ultrahonk          # prove + verify every circuit
mise run ultrahonk-build    # compile + execute every circuit
mise run ultrahonk-clean    # remove artifacts/ultrahonk
```

Environment:

```text
BB_BIN                  bb binary (default: bb, then ~/.bb/bb)
NARGO_BIN               nargo binary (default: nargo, then ~/.nargo/bin/nargo)
BB_VERIFIER_TARGET      bb verifier target (default: evm)
OUT_DIR                 output directory (default: artifacts/ultrahonk)
ULTRAHONK_ALLOW_UNPINNED=1
                        skip the exact bb/nargo version check
```

The CLI fails fast unless `bb` is 6.0.0 and `nargo` is 1.0.0. Override the
versions with `ULTRAHONK_ALLOW_UNPINNED=1` only for experiments.

Each package writes to `artifacts/ultrahonk/<package>/`:

```text
vk
vk_hash
proof
public_inputs
```

By default `BB_VERIFIER_TARGET=evm`, which uses the keccak transcript. For
faster off-chain proving, set `BB_VERIFIER_TARGET=noir-recursive`. The e2e
suite always runs the `evm` target.

## Proving SDK (TypeScript, WASM)

`algorand/sdk` is the client-side proving and verification SDK. It uses
[`@aztec-foundation/bb.js`](https://www.npmjs.com/package/@aztec-foundation/bb.js)
(Barretenberg compiled to WASM) with `@noir-lang/noir_js` for witness generation,
and the `algorand-ultrahonk` AVM verifier for on-chain verification. It does not
shell out to `nargo`, `bb`, or the Rust crates, so it runs in browsers and Node.

The SDK bundles compiled ACIR artifacts and bb 6.0.0 `evm`-target verification
keys for `deposit`, `spend_2x2` and `withdraw`, regenerated from `circuit/` with
`mise run build:sdk-artifacts`. Proving always uses the `evm` verifier target, so
proofs verify against the on-chain verifier.

```ts
import {
  buildVerificationGroup,
  circuits,
  createProver,
} from "algorand-ultrahonk-sdk";

const prover = await createProver({ threads: 1 });
const proof = await prover.deposit(inputs);
await prover.verifyLocal({ ...proof, verificationKey: circuits.deposit.vk });

const { group, verifierAddress } = await buildVerificationGroup({
  algod,
  verificationKey: circuits.deposit.vk,
  proof: proof.proof,
  publicInputs: proof.publicInputs,
  feePayer,
});
// Append application calls to `group`, then execute or simulate it.
```

Proofs are `{ proof: Uint8Array, publicInputs: Uint8Array }`, with public inputs
as concatenated 32-byte big-endian words. `verifyLocal` is a fast pre-submit
check; the security check is executing the verification group on chain, where
`rejectionReason(error)` distinguishes a verifier assert from an
infrastructure failure.

```sh
cd algorand
pnpm install

mise run test:sdk             # WASM proving, VK parity, local verification
mise run test:sdk:localnet    # prove then execute/simulate against LocalNet
mise run check:sdk-artifacts  # fail if circuits/ drifts from circuit/
```

See [`algorand/sdk/README.md`](algorand/sdk/README.md) for the API, browser
notes (COOP/COEP, CRS caching) and the `bin/prove.ts` CLI.

### E2E tests

The prove/verify tests are opt-in because they run real proofs. Both native
backends share the same suite through the `proving` crate:

```sh
mise run test:zk:ultrahonk   # requires bb + nargo
mise run test:zk:provekit    # requires provekit-cli
mise run test:zk:algorand    # requires bb + nargo, Node deps, and LocalNet
mise run test:sdk            # requires Node deps; no LocalNet
mise run test:zk             # all of the above
```

The native tasks are equivalent to:

```sh
cargo test -p e2e --test ultrahonk --test cli -- --include-ignored
cargo test -p e2e --test provekit -- --include-ignored
```

`test:zk:algorand` proves the same circuits with UltraHonk and verifies every
proof twice: natively with `bb verify`, and on-chain with the `HonkVerifier`
logic sig from `algorand/algorand-ultrahonk`. It requires LocalNet and the
parent `algorand/` Node dependencies:

```sh
cd algorand && pnpm install
mise run test:zk:algorand
```

`test:zk` runs all three suites and therefore also requires LocalNet and the
Node dependencies.

The contract backend spawns `algorand/bin/verify-proof.ts` through `tsx`. The
CLI takes a verification key, proof, and public-input file, executes the
verification transaction group on LocalNet, and prints a JSON result. It uses
the LocalNet defaults (`http://localhost:4001`); there are no extra environment
variables. Start LocalNet with `algokit localnet start` before running the
tests. The suite does not start or stop LocalNet itself.

The default `cargo test` still runs fast preflights. They skip when the
required binary is not installed and fail only when a tool is present with the
wrong pinned version. ProveKit currently reports availability rather than a
version, because `provekit-cli` does not expose a machine-readable version flag.
The contract preflight also skips when `tsx`, the checked-in TEAL artifacts, or
LocalNet are unavailable.

The suite covers every binary package in `circuit/` with both native backends:

1. Prove and verify the circuit.
2. Public inputs match the witness values in ACIR ABI order.
3. Tampered proofs, tampered public inputs, and tampered verification keys are
   rejected.
4. A spend with unbalanced values and a deposit with a mismatched amount are
   rejected. UltraHonk reports the Noir assertion message through `nargo
execute`; ProveKit currently reports the generic `Failed assertion`.
5. A `deposit` smoke test runs the actual `ultrahonk` binary.

The on-chain suite runs five cases per circuit:

1. A valid proof is accepted, gets a confirmed round, and the native verifier
   agrees.
2. A proof with a flipped bit in the W1 commitment is rejected with
   `SumcheckFailed`.
3. A public-input file with a flipped bit in its first word is rejected with
   `SumcheckFailed`.
4. The proof is rejected under another circuit's verification key. Rotating
   deposit -> spend and withdraw -> deposit changes the proof length and yields
   `ProofLengthWrong`; spend -> withdraw keeps the same `logN` and yields
   `PublicInputsLengthWrong`.
5. A verification key with a flipped bit in its first commitment is rejected
   with `SumcheckFailed`, because the contract hashes the whole key into the
   transcript.

Every contract case also runs the native verifier and requires the two verdicts
to agree. A mismatch, a Native rejection when acceptance was expected, or a
contract infrastructure failure fails the test rather than being mistaken for
an expected rejection.

Artifacts are written under `target/e2e/<backend>-<package>-<run>/` and removed
on success. On failure the directory is kept and its path is printed. Compiler
artifacts and execution witnesses live in each backend output directory's
`target/` subdirectory, not the shared `circuit/target/`, so separate suites can
run concurrently without overwriting each other's ACIR or witnesses.

Native negative tests require an explicit verifier rejection. Process crashes,
unknown exit diagnostics, I/O errors, and artifact decoding errors fail the test
as infrastructure failures rather than counting as proof rejection.

Generated files under `artifacts/ultrahonk/`, `artifacts/provekit/`, and
`target/e2e/` are ignored by git. The standalone ProveKit workflow and
`artifacts/*.pkp`/`*.pkv` files are untouched.

Solidity-verifier generation is not covered by this pipeline. On-chain
verification of the UltraHonk proofs is covered by the opt-in contract tests
above.

### Benchmarks

The `proving` crate includes a benchmark for both backends:

```sh
mise run bench
```

This is equivalent to:

```sh
cargo bench -p proving --bench prove --
```

By default every binary package is benchmarked with every available backend.
Compilation and key generation run once per backend/package before the timed
loop; the reported min/median/mean/max cover witness generation plus proof
generation. A proof-size column is included for context.

Select a backend, package, or run count explicitly:

```sh
cargo bench -p proving --bench prove -- --backend provekit --package spend_2x2
cargo bench -p proving --bench prove -- --backend ultrahonk --runs 10 --warmup 2
```

Backends whose toolchains are missing are skipped unless they were selected
explicitly. Generated keys and proofs are written under
`target/bench/proving/<backend>/<package>/`.

## SGX enclave signer (`sgx-app`)

`sgx-app` is the TEE signer service. It holds a **hybrid** signing identity: an
ML-DSA-65 key (post-quantum) and an Ed25519 key (classical, and directly usable
as an Algorand account key). Both are derived from a single 32-byte master seed
that is sealed with an SGX sealing key: the AES-128-GCM key comes from
`ENCLU[EGETKEY]` bound to the enclave's `MRENCLAVE`, the CPU `CPUSVN` and
`ISVSVN`, and the `DEBUG`/`MODE64BIT` attributes. The sealed blob lives on the
host, so the untrusted host only ever sees ciphertext. On startup the app
unseals the seed (resealing if the CPU microcode SVN changed) and then serves a
tiny TCP protocol:

```text
0x01                     -> [u32 len][ML-DSA-65 vk, 1952] [u32 len][Ed25519 vk, 32]
0x02 [u32 len][message]  -> [u32 len][ML-DSA-65 sig, 3309] [u32 len][Ed25519 sig, 64]
0x03 [u32 len][verifier.pkv] [u32 len][proof.np] [u32 len][public inputs]
                         -> [u8 status]
                            status 0x00:
                              [u32 len][signed message]
                              [u32 len][ML-DSA-65 sig, 3309]
                              [u32 len][Ed25519 sig, 64]
                            status 0x01:
                              [u32 len][UTF-8 error string]
```

`0x03` is the ProveKit verification command. It decodes the caller-supplied
`verifier.pkv`, decodes the `proof.np` bytes, checks that the proof's embedded
public inputs exactly match the supplied public inputs, and runs the ProveKit
verifier. Only then does it sign the returned message with both halves of the
hybrid key. On verification failure it returns status `0x01` and no signature.

`public inputs` are the proof's public inputs as concatenated **32-byte
big-endian** field words (the same layout used by `proving::public_inputs` and
the on-chain verifier notes). The count must match the proof's public input
count, and non-canonical field words are rejected rather than reduced. Private
witness signals are never sent to the enclave, compared, or included in the
signed message.

The signed message is a domain-separated envelope over public data only:

```text
"pq-privacy/sgx-app/provekit-verify/v2"
sha256(verifier.pkv)
u32be public_input_count || public inputs (32 bytes each)
```

The proof bytes are deliberately **not** in the signed message. The enclave
verifies the proof off-chain and then signs the public statement it proves. An
Algorand contract can therefore rebuild the signed message from the public
inputs in the app call and verify the signature, without carrying the proof or
revealing any private witness signals.

Because the verifier key is supplied by the caller, the enclave does not decide
which circuit is valid. The signature instead attests that _this_ public
statement was proven under _this_ key. A relying party must pin the expected
`sha256(verifier.pkv)` value and reject any signature whose message contains a
different digest; otherwise a caller could ask the enclave to verify against a
key for an unrelated (or trivial) circuit. A relying party should also verify
both signature halves over the returned message.

Both signatures over `0x02` cover the same raw message bytes (no extra prefix is
added, so the Ed25519 half can also authorize an Algorand transaction payload).
This is a hybrid signature only if the relying party verifies **both** and
rejects when either fails: an on-chain verifier that accepts only the Ed25519
half still has pre-quantum security, and one that accepts only ML-DSA-65 still
relies on the TEE. Each scheme seed is a separately labelled SHA-512 expansion
of the master seed (`pq-privacy/sgx-app/mldsa65/v1` and
`pq-privacy/sgx-app/ed25519/v1`), so the two private keys are independent,
neither is the master seed, and neither reveals the other.

The host-side persistence service is reached at `SGX_STORAGE_ADDR` (default
`127.0.0.1:9100`) and uses a matching two-command protocol (`0x01` load, `0x02`
save). The client socket listens at `SGX_LISTEN_ADDR` (default
`127.0.0.1:8080`).

### Verifier key trust model

The `0x03` request carries the verifier key, so no key material is embedded in
or provisioned into the enclave. The enclave only needs the key bytes long
enough to decode and verify the proof; it signs the key's SHA-256 digest as part
of the response so clients can pin the key they expect.

This means the trust model is explicit: the enclave verifies the proof against
whatever key the caller supplies, and the signature says which key was used.
The caller or on-chain contract must compare the digest in the signed message
with the digest of the expected circuit key
(`artifacts/provekit/<circuit>/verifier.pkv`).

### Running without SGX hardware

When built for the host (anything other than
`--target x86_64-fortanix-unknown-sgx`) the app uses a software emulation of
`EREPORT`/`RDRAND`/`EGETKEY` so the sealing and signing lifecycle can be tested
and demoed on a normal machine. Use the bundled file-backed storage shim in one
terminal:

```sh
cargo run -p sgx-app --bin storage-shim -- --file .sgx-sealed-state
```

and the app in another:

```sh
cargo run -p sgx-app
```

The shim stores the sealed blob verbatim at `--file` (default
`.sgx-sealed-state`, gitignored) and listens on `--listen` (default
`127.0.0.1:9100`). Restarting the app recovers the same hybrid keypair from the
sealed state; deleting the file creates a fresh one.

```sh
cargo test -p sgx-app   # or: mise run test:sgx
```

covers seal/unseal across reboots and CPU microcode updates, tamper rejection,
hybrid keypair persistence, the public-key/signing socket protocol including
verification of both signature halves, and the `0x03` message encoding and
request validation.

The full proof-backed verification path is opt-in because it generates real
ProveKit keys and a proof with `provekit-cli` and `nargo`:

```sh
cargo test -p sgx-app -- --ignored   # or: mise run test:sgx:provekit
```

It proves the deposit circuit, verifies the proof through the `0x03` socket
command, checks both signatures over the returned message, checks that the
message contains the public inputs but not the proof bytes, and checks that
tampered public inputs, a tampered proof, and a wrong verifier key are rejected.

To build the real SGX backend:

```sh
rustup target add x86_64-fortanix-unknown-sgx
cargo build -p sgx-app --target x86_64-fortanix-unknown-sgx
```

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
bootstrap(teeSenders, zkVerifiers)
deposit(zkVerifierTxn, payment)
sealEpoch()
spend(zkVerifierTxn, utxoOwnerChainAddressTxn, rootEpochs)
withdraw(zkVerifierTxn, utxoOwnerChainAddressTxn, rootEpochs, recipient)
```

The note tree is addressed by four box keys - `state`, `rootCache`, `zeroHashes`
and the `epochBoxes` prefix - which are compiler constants in
`privacy_pool.algo.ts` (`utxoTree()`). No call carries them, and every box access
resolves to a fixed key. A pool app has one note tree: a second tree later gets
its own keys and its own methods, since the tree's keys are baked into the
program rather than into growable state.

Because those keys are not readable from chain state, the contract also declares
`utxoState`, `utxoRootCache`, `utxoZeroHashes` and `utxoEpochBoxes` members that
nothing reads or writes. They are pure ARC-56 metadata: the compiler publishes
the tree's box keys, box types and the `TreeState` layout from them, which is how
a client - and the test suite - finds and decodes the tree. Unused declarations
cost no bytecode and no min balance; only boxes that are actually created do.

The tree's own mutable state - rotating index, epoch counter, last root and the
subtree frontier - lives in the tree's `state` box rather than in global state,
so a tree operation costs one box read and one box write and the app's declared
schema stays free of tree storage.

The authorized TEE senders are stored separately from the app creator and are
supplied as an argument to `bootstrap`. They can be any accounts, not
necessarily the creator. The set is fixed at bootstrap: there is no way to add
or remove a sender afterwards, so replacing a TEE means deploying a new app.
Every state-changing method requires the caller to be one of them.

The TEE sender is normally the `TeeSender` logic sig in
`algorand/contracts/tee_sender.algo.ts`, whose address is handed to `bootstrap`.
Its program verifies the enclave's signature over the public inputs, so a call
from that address only succeeds when the enclave attested to the statement it
acts on (see [The TEE sender attests to the public inputs](#the-tee-sender-attests-to-the-public-inputs)).

### Proofs are checked on chain

Every circuit has its own UltraHonk verification key, so every circuit has its
own `HonkVerifier` logic sig address. `bootstrap` therefore takes a set of
verifier addresses, and each pool method requires a grouped transaction whose
sender is one of them. Before the app call runs, the verifier's logic sig has
already checked the proof in the same group, so the app call can only succeed
when a proof really was verified.

### The public inputs come from the verifier's note

The verifier's transaction carries the proof's public inputs in its note, and
the contract reads the pool inputs straight out of it. No root, nullifier, leaf,
fee, owner address or amount is passed as an app argument, so a relayer cannot
submit values the proof never authorised. The pinned layout is what tells the
circuits apart: a note of the wrong length means the wrong circuit.

| method     | public-input words (in order)                                                                                             |
| ---------- | ------------------------------------------------------------------------------------------------------------------------- |
| `deposit`  | output leaf, deposit amount                                                                                               |
| `spend`    | 2 roots, 2 nullifiers, 2 output commitments, fee, owner chain address                                                     |
| `withdraw` | 2 roots, 2 nullifiers, change commitment, recipient (4 big-endian u64 limbs), withdrawal amount, fee, owner chain address |

Amounts arrive as 32-byte field words, so the contract checks that the top 24
bytes are zero before reading them as `uint64`; its fee and amount arithmetic is
therefore provably 64-bit. `withdraw` also rebuilds the recipient's address from
its four limbs and asserts it matches the `recipient` argument, which keeps the
payout destination visible in the call.

- `deposit` reads the deposit amount from the grouped payment, checks that the
  payment goes to the app and that it matches the proof's public input, then
  appends the deposit commitment to the tree.
- `sealEpoch` seals the current tree as an epoch and starts a fresh tree. It is
  normally triggered automatically when the tree fills, but the current sender
  can also seal a partial epoch.
- `spend` validates one authenticated root and epoch per input, records
  nullifiers, and appends output commitments. Because each input carries its own
  root, a single spend can combine notes from different epochs.
- `withdraw` validates one authenticated root and epoch per input, records
  nullifiers, appends the change commitment, checks that the app retains its box
  minimum balance, and pays the withdrawal amount to `recipient` with an inner
  payment.
- `spend` and `withdraw` use the public fee to cover nullifier box MBR, then pass
  any excess to the existing grouped fee-coverage helper. A sender with no ALGO
  can therefore submit these calls when the next transaction in the group is a
  zero-amount payment back to the app.
- `spend` and `withdraw` take `utxoOwnerChainAddressTxn`, a grouped transaction
  whose sender must be the owner chain address the proof reveals. The contract
  reduces that sender's 32-byte address modulo the BN254 modulus and compares it
  to the revealed value, so the address binding is enforced on-chain and not only
  by the verifier. A zero owner chain address skips the check and leaves the note
  protected by the proof alone; any transaction may be passed in that case.

Roots from the current epoch are checked against the recent-root cache. Roots
from older epochs are checked against the final root stored in that epoch's box,
so rotating the tree never makes unspent notes unspendable.

A sealed-epoch withdrawal touches eight boxes (two nullifiers, the epoch box, the
two authorization boxes and the tree's state, root-cache and zero-hash boxes),
which with the recipient account is one reference over the AVM's limit of eight
per app call. Paying a distinct recipient from a sealed epoch therefore needs
either fewer boxes or an AVM access list; the contract tests pay the pool itself
in that case.

### The TEE sender attests to the public inputs

A logic sig's address is derived from its program, so anyone can submit
transactions from it. The `TeeSender` program therefore re-establishes the
enclave's authorization itself: it approves a call only if the enclave signed
the statement the call acts on.

`sgx-app` verifies a ProveKit proof inside the enclave and signs this message
(`sgx-app/src/provekit.rs::encode_message`):

```text
"pq-privacy/sgx-app/provekit-verify/v2"   domain tag
sha256(verifier.pkv)                      32 byte digest of the circuit's key
u32be public_input_count                  4 byte big-endian word count
public inputs                             32 bytes per input
```

The proof is not part of the message, so the whole statement can be rebuilt on
chain from public data. The signature travels in the note of the TEE's app call,
followed by the public inputs it covers:

```text
note = [64 byte Ed25519 signature][32 bytes per public input]
```

The program rebuilds the message from that note and verifies it against the
enclave's Ed25519 key, both pinned at compile time (`TMPL_ED25519_PUBKEY`). It
also pins `sha256(verifier.pkv)` per method (`TMPL_ALLOWED_METHODS`), so an
attestation the enclave made for one circuit cannot be reused for another, and
the pool app id it may call or fund (`TMPL_POOL_APP_ID`).

`spend`, `deposit` and `withdraw` then assert that the public inputs in the
attestation are exactly the ones the verifier transaction approved. Without that
comparison a valid attestation could be replayed with public inputs the enclave
never signed, which is the one thing verifying the signature alone cannot
prevent.

Two consequences of an lsig sender:

- The program only approves the three proof methods above plus the pool's
  zero-amount fee-coverage payment, which can only move the TEE's balance into
  the pool. It refuses `sealEpoch`, because the enclave signs proof statements
  and an epoch seal is not one of them. Sealing still happens automatically when
  the tree fills; an operator that needs to seal a partial epoch has to be
  allowlisted as a TEE sender in its own right.
- The enclave also produces an ML-DSA-65 signature over the same statement. The
  logic sig will verify that half too once the AVM can, which lengthens the
  attestation prefix (`TEE_SIGNATURE_SIZE` in `privacy_pool.algo.ts`).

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
deposit, spend, withdrawal, nullifier, root, sender authorization, balance, and
fee checks through [`@algosdk/future`](https://github.com/algorandfoundation/algosdk-future-ts).

There are three suites:

- `test/privacy_pool.e2e.test.ts` exercises the contract's logic directly. Its
  calls carry hand-built public-input notes from a plain account that the test
  allowlists as a verifier, so it is fast and needs no proving. It covers the
  bootstrap, tree, epoch, nullifier, liability, balance and fee rules.
- `test/privacy_pool.proofs.e2e.test.ts` is the proof-backed end-to-end run. It
  proves the deposit, spend and withdrawal circuits with the SDK, submits each
  proof's real `HonkVerifier` group in the same Algorand group as the app call,
  and checks that the pool state and public balances match. It also asserts that
  an unlisted verifier, another circuit's note, a replayed nullifier and a
  substituted recipient are all rejected on chain.
- The same file runs the attestation path against the real enclave binary, over
  its TCP socket, when the toolchain is installed. `test/sgx-enclave.ts` starts
  `sgx-app` (host build, mock SGX backend) plus its `storage-shim`, proves one
  deposit statement with both backends - ProveKit, which the enclave verifies
  before signing, and UltraHonk, which the pool's verifier transaction proves on
  chain - and asks the enclave for its signature with `0x03`. The returned
  message must equal the encoding rebuilt in TypeScript, and the signature is
  then spent through the `TeeSender` logic sig in a real pool call. It also
  checks that the same signature presented with another proven statement is
  rejected on chain. It needs `cargo`, `nargo` and `provekit-cli`
  (`e2e/src/bin/provekit-artifacts.rs` produces the ProveKit artifacts) and is
  skipped when they are missing.
- `test/privacy_pool.tee_sender.e2e.test.ts` bootstraps with the `TeeSender`
  logic sig as the TEE sender and runs deposit, spend and withdrawal through it.
  The enclave's key is emulated locally (`signTeeAttestation` in
  `src/tee-sender.ts`); the logic sig itself is assembled by algod and executed
  by the network. It also checks that forged attestations, an unpinned signing
  key, an attestation for another circuit, public inputs the enclave never signed,
  un-attestable methods and payments anywhere but the pool are all rejected.
- `test/tee_attestation.test.ts` pins the attestation encoding against `sgx-app`'s
  `encode_message` and the ARC-4 selectors the logic sig maps to verifier-key
  digests, so a change on either side of the interface shows up as a failure.

Start LocalNet once:

```sh
algokit localnet start
```

Then run the suites:

```sh
cd algorand
pnpm install
pnpm test:e2e     # contract logic, no proving
pnpm test:tee     # the TEE sender logic sig
pnpm test:proofs  # proof-backed deposit -> spend -> withdrawal, incl. the enclave
pnpm test:all     # all three
```

The suites compile the contract, compile the `TeeSender` logic sig and
regenerate the typed ARC-56 client before running, so no separate build step is
required. The generated
`generated/PrivacyPoolClient.ts` client is built with the
[`@algosdk/typed-client-generator`](https://github.com/algorandfoundation/algosdk-future-ts/tree/main/packages/generator)
(`algosdk-future`) CLI.

Compiling the contract needs the `puya` binary that `puya-ts` calls. `puya-ts`
downloads it on first use; if that download is interrupted it leaves a truncated
binary in `node_modules/.../puya-ts/.puya/<version>/puya`, which fails with
`Unexpected output from puya --version`. Re-extract the release tarball into that
directory to repair it.

To only produce the ARC-56 artifact:

```sh
pnpm build:contract
```

To only compile the `TeeSender` logic sig and embed its TEAL:

```sh
pnpm build:tee
```

To compile the contract and regenerate the typed client without running tests:

```sh
pnpm build:client
```
