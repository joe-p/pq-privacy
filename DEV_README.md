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
// Group 1: add the pool's stageDeposit call to `group`, then execute it.
// Group 2: submit the enclave-attested deposit/spend/withdraw apply call. Each
// bootstrapped TEE signer submits its own call; the call that reaches the
// bootstrap threshold commits. Spend and withdraw apply calls need an AVM access
// list (see the contract section).
```

Proofs are `{ proof: Uint8Array, publicInputs: Uint8Array }`, with public inputs
as concatenated 32-byte big-endian field elements. `verifyLocal` is a fast
pre-submit check; the security check is executing the verification group on
chain, where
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
3. A public-input file with a flipped bit in its first field element is
   rejected with `SumcheckFailed`.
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
`ISVSVN`, and the Intel SDK's default sealing attribute mask (which includes
`DEBUG`, so a debug enclave cannot unseal a production enclave's seed, and
excludes `XFRM`, so the seed survives a change in enabled CPU features). The sealed blob lives on the
host, so the untrusted host only ever sees ciphertext. On startup the app
unseals the seed (resealing if the CPU microcode SVN changed) and then serves a
tiny TCP protocol:

```text
0x01                     -> [u32 len][ML-DSA-65 vk, 1952] [u32 len][Ed25519 vk, 32]
0x03 [u32 len][verifier.pkv] [u32 len][proof.np] [u32 len][public inputs]
                         -> [u8 status]
                            status 0x00:
                              [u32 len][attested message]
                              [u32 len][ML-DSA-65 sig, 3309]
                              [u32 len][Ed25519 sig, 64]
                            status 0x01:
                              [u32 len][UTF-8 error string]
```

`0x03` is the ProveKit verification command. It decodes the caller-supplied
`verifier.pkv`, decodes the `proof.np` bytes, checks that the proof's embedded
public inputs exactly match the supplied public inputs, and runs the ProveKit
verifier. Only then does it sign the SHA-512/256 digest of the returned message
with both halves of the hybrid key. On verification failure it returns status
`0x01` and no signature.

`public inputs` are the proof's public inputs as concatenated **32-byte
big-endian** field elements (the same layout used by `proving::public_inputs`
and the on-chain verifier notes). The count must match the proof's public input
count, and non-canonical field elements are rejected rather than reduced.
Private witness signals are never sent to the enclave, compared, or included in
the signed message.

The signed message is a domain-separated envelope over public data only, and the
enclave signs its **SHA-512/256 digest** rather than the envelope itself:

```text
sha512_256(
    "pq-privacy/sgx-app/provekit-verify/v3"
    sha256(verifier.pkv)
    u32be public_input_count || public inputs (32 bytes each)
)
```

Signing the 32 byte digest keeps the enclave's signature input fixed-size no
matter how large the public statement grows, and lets a verifier hash the rebuilt
envelope with a single `sha512_256` opcode. The domain tag stays inside the
digest preimage, so signatures remain domain separated.

The proof bytes are deliberately **not** in the signed message. The enclave
verifies the proof off-chain and then signs the digest of the public statement it
proves. An Algorand contract can therefore rebuild the envelope from the public
inputs in the app call, hash it and verify the signature, without carrying the
proof or revealing any private witness signals. The `0x03` response still
returns the whole envelope, so a client can check its contents directly; the
signatures cover `sha512_256(envelope)`.

Because the verifier key is supplied by the caller, the enclave does not decide
which circuit is valid. The signature instead attests that _this_ public
statement was proven under _this_ key. A relying party must pin the expected
`sha256(verifier.pkv)` value and reject any signature whose message contains a
different digest; otherwise a caller could ask the enclave to verify against a
key for an unrelated (or trivial) circuit. A relying party should also verify
both signature halves over the returned digest.

Both signatures over `0x03` cover the same bytes - the SHA-512/256 digest of the
envelope above - and no prefix is added beyond it. This is a hybrid signature
only if the relying party verifies **both** and rejects when either fails: an
on-chain verifier that accepts only the Ed25519 half still has pre-quantum
security, and one that accepts only ML-DSA-65 still relies on the TEE. Each scheme seed is a separately labelled SHA-512 expansion
of the master seed (`pq-privacy/sgx-app/mldsa65/v1` and
`pq-privacy/sgx-app/ed25519/v1`), so the two private keys are independent,
neither is the master seed, and neither reveals the other.

The host-side persistence service is reached at `--storage ADDR` (default
`127.0.0.1:9100`) and uses a matching two-command protocol (`0x01` load, `0x02`
save). The client socket listens at `--listen ADDR` (default
`127.0.0.1:8080`). The host build also reads `SGX_STORAGE_ADDR` /
`SGX_LISTEN_ADDR` when the flags are absent, but an SGX enclave never sees the
host environment, so on real hardware only the flags work.

### Verifier key trust model

The `0x03` request carries the verifier key, so no key material is embedded in
or provisioned into the enclave. The enclave only needs the key bytes long
enough to decode and verify the proof; it signs the key's SHA-256 digest as part
of the response so clients can pin the key they expect.

This means the trust model is explicit: the enclave verifies the proof against
whatever key the caller supplies, and the signature says which key was used.
The caller or on-chain contract must compare the key digest inside the attested
message with the digest of the expected circuit key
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
cargo test -p sgx-app -- --ignored --skip test_provekit_verify_then_sign_real_enclave
# or: mise run test:sgx:provekit
```

It proves the deposit circuit, verifies the proof through the `0x03` socket
command, checks both signatures over the returned message, checks that the
message contains the public inputs but not the proof bytes, and checks that
tampered public inputs, a tampered proof, and a wrong verifier key are rejected.

### Running on SGX hardware

The real backend targets [Fortanix EDP](https://edp.fortanix.com/)
(`x86_64-fortanix-unknown-sgx`). Building it needs an x86_64 Linux host with
`clang` and glibc headers, plus:

```sh
rustup toolchain install nightly-2026-12-01 --target x86_64-fortanix-unknown-sgx
cargo install fortanix-sgx-tools sgxs-tools
```

- **Nightly:** `sgx-isa`'s `sgxstd` feature uses `#![feature(sgx_platform)]`,
  so the SGX build is pinned to `nightly-2026-12-01`. Host builds and tests stay
  on stable.
- **C dependencies:** ProveKit links the zstd and liblzma C libraries. EDP has
  no libc, so `sgx-app/src/c_shim.rs` supplies the symbols they reference: a
  real `malloc`/`calloc`/`realloc`/`free` on top of Rust's allocator, and
  single-threaded stubs for the `pthread_*`/signal/clock functions used only by
  code the enclave never runs (liblzma's multi-threaded encoder and zstd's
  dictionary builder). zstd is compiled with its `thin` feature on the SGX
  target because its default runtime CPU dispatch executes `CPUID`, which
  faults inside an enclave. If a dependency bump adds an undefined symbol, the
  link fails and names it; add it to the shim.
- **glibc headers on a bare-metal target:** EDP has no C sysroot, so the mise
  tasks borrow the host's glibc headers with `-isystem`. glibc's
  `bits/floatn.h` assumes clang on x86_64 supports `_Float128`/`__float128`,
  which clang rejects for the underlying `x86_64-elf` target. Defining
  `__INTEL_LLVM_COMPILER` and `SYCL_LANGUAGE_VERSION` makes glibc take its
  existing "no `_Float128`" branch (`__HAVE_FLOAT128=0`), which the C libraries
  do not use.
- **LVI hardening:** the Rust code is LVI-hardened by the target itself, but
  `cc` adds nothing for C. The mise tasks set
  `CFLAGS_x86_64_fortanix_unknown_sgx` to clang's `-mlvi-hardening` and
  `-x86-experimental-lvi-inline-asm-hardening`, which also hardens the
  hand-written `.S` files (sha2-asm, blake3, zstd), so build the enclave
  through them.

Build, or build and launch with `ftxsgx-runner-cargo` (configured in
`.cargo/config.toml`, enclave layout from `[package.metadata.fortanix-sgx]` in
`sgx-app/Cargo.toml`):

```sh
mise run build:sgx
mise run run:sgx -- --listen 0.0.0.0:8080 --storage 127.0.0.1:9100
```

with the storage shim running on the host as above.

The proof-backed verification test can run against the real enclave binary on
SGX hardware:

```sh
mise run test:sgx:enclave
```

It builds the Fortanix EDP enclave, converts and signs it, starts the
file-backed storage shim in a temporary directory, launches the enclave on
random localhost ports, and runs `test_provekit_verify_then_sign_real_enclave`
against it. The test fetches the enclave's own public keys over the `0x01`
command, proves the deposit circuit, verifies the proof through `0x03`, checks
both signatures over the attested message with the enclave's keys, and checks
that tampered public inputs, a tampered proof, and a wrong verifier key are
rejected. It re-executes itself through `sg sgx` if the current login session
does not yet have the new group.

For a signed production enclave, convert and sign it with the same layout values:

```sh
ELF=target/x86_64-fortanix-unknown-sgx/release/sgx-app
ftxsgx-elf2sgxs $ELF --heap-size 0x10000000 --stack-size 0x800000 --threads 4
openssl genrsa -3 3072 > enclave-signing-key.pem   # once; keep it safe
sgxs-sign --key enclave-signing-key.pem $ELF.sgxs $ELF.sig
ftxsgx-runner $ELF.sgxs --listen 0.0.0.0:8080 --storage 127.0.0.1:9100
```

`sgxs-sign` without `-d` produces a non-debug enclave. The seal key is bound to
`MRENCLAVE`, so any rebuild that changes the binary creates a new signing
identity.

The heap (256 MiB), per-thread stack (8 MiB) and thread count (4) are
estimates, not measurements. rayon starts one worker because EDP reports no
available parallelism, and every thread needs a free TCS. Measure on hardware
and adjust.

There is no remote attestation yet: nothing ties the enclave's public keys to
its `MRENCLAVE` for a remote party.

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
bootstrap(teeVerifiers, zkVerifiers, teeThreshold)
stageDeposit(zkVerifierTxn, mbrPayment)
stageSpend(zkVerifierTxn, mbrPayment)
stageWithdraw(zkVerifierTxn, mbrPayment)
deposit(payment)
spend(utxoOwnerChainAddressTxn, rootEpochs)
withdraw(utxoOwnerChainAddressTxn, rootEpochs, recipient)
sealEpoch()
```

A statement is processed in two phases:

1. **Verify and stage.** The client submits the UltraHonk verification group
   together with `stageDeposit`, `stageSpend` or `stageWithdraw`. The verifier
   logic sig proves the proof on chain, and the stage call records the proof's
   public inputs in the pool's `pendingStatements` box map under the digest the
   enclave will sign. Staging is permissionless: the grouped verifier
   transaction is the only authorization. The stager pays the pending box's MBR.
2. **Attest and apply.** Each bootstrapped `TeeVerifier` logic sig submits its own
   group with a call to `deposit`, `spend` or `withdraw`. The logic sig checks
   the enclave's signature over the digest in the note; the pool loads the
   pending statement for that digest, checks it belongs to this apply method,
   and records that verifier's attestation. Until the bootstrap threshold is
   reached, the call succeeds without changing the tree, nullifiers, liability
   or balances. The call that reaches the threshold deletes the box, refunds its
   MBR to the stager, and performs the tree, nullifier, liability and payment
   changes atomically.

The groups are independent: a client may stage one or more statements and
attest to them later, in any order, and the same stage group can be submitted by
any funded relayer. The API is designed for separate apply groups; combining
both phases in one group would also require explicitly listing resources for the
stage app call, because the apply call disables automatic resource population.
An applied statement refunds its pending-box MBR; a statement that never reaches
its threshold keeps that MBR in the app, and can still be applied later because
the pending box has no expiry in this version.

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

The authorized TEE verifiers and the N-of-M `teeThreshold` are stored separately
from the app creator and are supplied as arguments to `bootstrap`. They can be
any accounts, not necessarily the creator. The set and threshold are fixed at
bootstrap: there is no way to add, remove or re-threshold a verifier afterwards,
so replacing a TEE or changing the quorum means deploying a new app. Duplicate
verifier addresses are rejected. The apply methods (`deposit`, `spend`,
`withdraw` and the test-only `sealEpoch`) require the caller to be one of the
bootstrapped verifiers. `sealEpoch` is a partial-epoch test helper and stays
single-verifier; it has no pending statement to threshold. The `stage*` methods
are deliberately permissionless: their only authorization is the grouped
UltraHonk verifier transaction and the pinned public-input layout.

Each TEE verifier is normally a `TeeVerifier` logic sig in
`algorand/contracts/tee_verifier.algo.ts`, whose address is handed to `bootstrap`.
Its program verifies the enclave's signature over the attestation digest, so a
call from that address only succeeds when that enclave attested to the statement
the apply call acts on (see [The TEE verifier attests to the public inputs](#the-tee-verifier-attests-to-the-public-inputs)).
Every verifier submits an independent call, and the pool counts distinct
verifiers until the bootstrap threshold is reached.

### Proofs are checked on chain, then staged

Every circuit has its own UltraHonk verification key, so every circuit has its
own `HonkVerifier` logic sig address. `bootstrap` therefore takes a set of
verifier addresses, and each `stage*` method requires a grouped transaction
whose sender is one of them. Before the stage app call runs, the verifier's
logic sig has already checked the proof in the same group, so a statement can
only be staged when a proof really was verified.

The stage and apply methods are deliberately separated. The apply methods do not
take a verifier transaction and do not re-check the proof: they attest to the
pending statement the stage group recorded. Each TEE signature is what
contributes one attestation, and the pending statement is what ties every
signature to the public inputs the verifier approved.

### The public inputs are staged under the attestation digest

The verifier's transaction carries the proof's public inputs in its note. A
`stage*` call reads the pool inputs straight out of that note, computes

```text
digest = sha512_256(domain || sha256(verifier.pkv) || u32be count || public inputs)
```

and creates `pendingStatements[digest]`. The value is

```text
[1 byte action][32 byte stager][8 byte remaining][bitmap][public inputs]
```

The action binds the statement to one apply method, and the stager is the
account the pending box MBR is refunded to. `remaining` starts at the bootstrap
threshold. `bitmap` has one bit per bootstrapped TEE verifier; a verifier can set
only its own bit, so one captured attestation cannot be replayed to satisfy the
quorum. No root, nullifier, leaf, fee, owner address or amount is passed as an
apply argument, so a relayer cannot submit values the proof never authorised.
The pinned layout is what tells the circuits apart: a note of the wrong length
means the wrong circuit.

| stage method     | apply method | public-input field elements (in order)                                                                                    |
| ---------------- | ------------ | ------------------------------------------------------------------------------------------------------------------------- |
| `stageDeposit`   | `deposit`    | output leaf, deposit amount                                                                                               |
| `stageSpend`     | `spend`      | 2 roots, 2 nullifiers, 2 output commitments, fee, owner chain address                                                     |
| `stageWithdraw`  | `withdraw`   | 2 roots, 2 nullifiers, change commitment, recipient (4 big-endian u64 limbs), withdrawal amount, fee, owner chain address |

Each apply call's note is `[64 byte Ed25519 signature][32 byte digest]`. The
pool looks the pending box up by that digest, checks the stored action matches
the method and the stored inputs hash back to the digest under the method's
pinned verifier key, then sets the caller's bitmap bit and decrements
`remaining`. If the counter is still positive, the call returns without making
any other changes. The call that decrements it to zero deletes the box and
refunds its measured MBR to the stager before making any tree or money changes.

Amounts arrive as 32-byte field elements, so the contract checks that the top 24
bytes are zero before reading them as `uint64`; its fee and amount arithmetic is
therefore provably 64-bit. `withdraw` also rebuilds the recipient's address from
its four limbs and asserts it matches the `recipient` argument, which keeps the
payout destination visible in the call.

- `stageDeposit`, `stageSpend` and `stageWithdraw` are permissionless. Each
  requires a grouped verifier transaction, checks the note length for its
  circuit, and requires an MBR payment from the stager that exactly matches the
  pending box's measured cost.
- `deposit` records one attestation per call. A non-committing call must carry a
  zero-amount payment so it cannot move the depositor's funds early. The
  committing call reads the deposit amount from the grouped payment, checks that
  the payment goes to the app and that it matches the staged public input, then
  appends the deposit commitment to the tree.
- `sealEpoch` seals the current tree as an epoch and starts a fresh tree. It is
  normally triggered automatically when the tree fills, but the current sender
  can also seal a partial epoch.
- `spend` records one attestation per call. The committing call validates one
  authenticated root and epoch per input, records nullifiers, and appends output
  commitments. Because each input carries its own root, a single spend can
  combine notes from different epochs.
- `withdraw` records one attestation per call. The committing call validates one
  authenticated root and epoch per input, records nullifiers, appends the change
  commitment, checks that the app retains its box minimum balance, and pays the
  withdrawal amount to `recipient` with an inner payment.
- `spend` and `withdraw` use the public fee to cover nullifier box MBR, then pass
  any excess to the existing grouped fee-coverage helper. A verifier with no ALGO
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

### Reference limit and the access list

A spend or withdrawal apply call touches the authorized-verifier box, the pending
box, two nullifier boxes, and the tree's state, root-cache and zero-hash boxes.
A sealed epoch adds an epoch box, and a withdrawal adds the recipient and stager
accounts. That is more than the legacy limit of eight accounts, apps, assets and
boxes per app call.

`deposit` fits in the legacy arrays and the composer populates its resources
automatically. `spend` and `withdraw` instead use the AVM access list, which
allows up to 16 entries and is mutually exclusive with the legacy arrays. A
client building these apply calls must list every resource explicitly and set
`populateAppCallResources = false` on the composer; otherwise the composer tries
to populate a box into the access-list transaction and fails.

The resources to list are:

- the `teeVerifiers` box (`"t" || TEE verifier`);
- the pending box (`"p" || note digest`);
- the two nullifier boxes (`"n" || nullifier`);
- the tree's `"us"`, `"uc"` and `"uz"` boxes;
- the epoch box (`"ue" || u64be(epoch / 32)`) for each input epoch, plus the
  current epoch's box because an automatic rotation may create it;
- the stager account and, for a withdrawal, the recipient account unless it is
  the pool itself.

`algorand/src/pool.ts::poolApplyAccessList` builds this list; the tests wrap it
with their default verifier-key digest in `test/helpers.ts::applyAccessList`.

### The TEE verifier attests to the public inputs

A logic sig's address is derived from its program, so anyone can submit
transactions from it. The `TeeVerifier` program therefore re-establishes the
enclave's authorization itself: it approves a call only if the enclave signed a
digest, which the pool then matches against the statement the call acts on.

`sgx-app` verifies a ProveKit proof inside the enclave and signs the SHA-512/256
digest of this message (`sgx-app/src/provekit.rs::encode_message` and
`attestation_digest`):

```text
sha512_256(
  "pq-privacy/sgx-app/provekit-verify/v3"   domain tag
  sha256(verifier.pkv)                      32 byte digest of the circuit's key
  u32be public_input_count                  4 byte big-endian public-input count
  public inputs                             32 bytes per input
)
```

The proof is not part of the message, so the whole statement can be rebuilt on
chain from public data, and the signature input is a fixed 32 bytes. The note of
the TEE's app call carries the signature and that digest, and nothing else:

```text
note = [64 byte Ed25519 signature][32 byte SHA-512/256 digest]
```

The logic sig checks the signature over the digest against the enclave's
Ed25519 key, both pinned at compile time (`TMPL_ED25519_PUBKEY`). It never sees
the proof's public inputs - they live in the pending statement the stage group
recorded - so it cannot rebuild the message, and it does not try. It also allows
only the group-2 apply methods' selectors (`TMPL_ALLOWED_METHODS`) and the pool
app id it may call or fund (`TMPL_POOL_APP_ID`).

`PrivacyPool` is what checks the digest was computed correctly. `spend`,
`deposit` and `withdraw` load the pending box named by the note digest, rebuild
`sha512_256(domain || sha256(verifier.pkv) || u32be count || public inputs)` from
the box value, hash it with the `sha512_256` opcode, and refuse the call unless
it equals both the note digest and the box key. The key digest comes from the
pool's own compile-time table (`TMPL_ALLOWED_METHODS` in
`privacy_pool.algo.ts`, deployed through ARC-56 template variables), so an
attestation the enclave made for one circuit cannot be reused for another, and
one made for different public inputs cannot be replayed. That comparison is the
one thing verifying the signature alone cannot prevent.

The pool also enforces N-of-M quorum. Each bootstrapped verifier has a bitmap
index, and an apply call sets only that verifier's bit and decrements the pending
box's remaining counter. A replayed attestation from the same verifier fails
because its bit is already set, so reaching the threshold requires N distinct
bootstrapped verifiers. The call that reaches zero commits the statement.

The pending box reserves `ceil(M/8)` bitmap bytes plus the header and public
inputs, where M is the number of bootstrapped verifiers. The stager pays that MBR
once with the stage call; it is refunded on commit. `bootstrap` rejects a verifier
set whose largest pending box would exceed the AVM box limit.

Two consequences of an lsig verifier:

- The program only approves the three apply methods above plus the pool's
  zero-amount fee-coverage payment, which can only move the TEE's balance into
  the pool. It refuses the permissionless `stage*` methods and `sealEpoch`,
  because the enclave signs proof statements and neither a stage call nor an
  epoch seal is one of them. Sealing still happens automatically when the tree
  fills; an operator that needs to seal a partial epoch has to be allowlisted as
  a TEE verifier in its own right.
- The enclave also produces an ML-DSA-65 signature over the same digest. The
  logic sig will verify that half too once the AVM can, which lengthens the
  attestation prefix (`TEE_SIGNATURE_SIZE` / `TEE_DIGEST_SIZE` in
  `privacy_pool.algo.ts`).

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

The main suites are:

- `test/privacy_pool.e2e.test.ts` exercises the contract's logic directly. Its
  stage groups carry hand-built public-input notes from a plain account that the
  test allowlists as a verifier, so it is fast and needs no proving. It covers
  the bootstrap, stage/apply split, pending-box MBR and refund, tree, epoch,
  nullifier, liability, balance and fee rules.
- `test/privacy_pool.proofs.e2e.test.ts` is the proof-backed end-to-end run. It
  proves the deposit, spend and withdrawal circuits with the SDK, submits each
  proof's real `HonkVerifier` group together with the `stage*` call, and then
  submits the enclave-attested apply call. It checks that the pool state and
  public balances match, and asserts that an unlisted verifier, another
  circuit's note, a replayed nullifier and a substituted recipient are all
  rejected on chain.
- The same file runs the attestation path against the real enclave binary, over
  its TCP socket, when the toolchain is installed. `test/sgx-enclave.ts` starts
  `sgx-app` (host build, mock SGX backend) plus its `storage-shim`, proves one
  deposit statement with both backends - ProveKit, which the enclave verifies
  before signing, and UltraHonk, which the stage group's verifier transaction
  proves on chain - and asks the enclave for its signature with `0x03`. The
  returned message must equal the encoding rebuilt in TypeScript, the statement
  is staged, and the signature is then spent through the `TeeVerifier` logic sig
  in a real apply call. It also checks that the same signature presented with
  another staged statement is rejected on chain. It needs `cargo`, `nargo` and
  `provekit-cli`
  (`e2e/src/bin/provekit-artifacts.rs` produces the ProveKit artifacts) and is
  skipped when they are missing.
- `test/privacy_pool.tee_verifier.e2e.test.ts` bootstraps with the `TeeVerifier`
  logic sig as the TEE verifier, stages statements from an ordinary funded relayer,
  and runs deposit, spend and withdrawal through the logic sig. The enclave's key
  is emulated locally (`signTeeAttestation` in `src/tee-verifier.ts`); the logic
  sig itself is assembled by algod and executed by the network. It also checks
  that forged attestations, an unpinned signing key, an attestation for another
  circuit, public inputs the enclave never signed, un-attestable methods and
  payments anywhere but the pool are all rejected. It also runs a 2-of-3 board
  that proves a first attestation does not move the tree, rejects a duplicate
  verifier, and commits only when a second distinct verifier attests.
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
pnpm test:tee     # the TEE verifier logic sig
pnpm test:proofs  # proof-backed deposit -> spend -> withdrawal, incl. the enclave
pnpm test:all     # all three
```

The suites compile the contract, compile the `TeeVerifier` logic sig and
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

To only compile the `TeeVerifier` logic sig and embed its TEAL:

```sh
pnpm build:tee
```

To compile the contract and regenerate the typed client without running tests:

```sh
pnpm build:client
```
