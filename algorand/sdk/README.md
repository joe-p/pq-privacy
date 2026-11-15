# algorand-ultrahonk-sdk

Prove UltraHonk zero knowledge proofs for Algorand with
[`@aztec-foundation/bb.js`](https://www.npmjs.com/package/@aztec-foundation/bb.js)
(the Barretenberg WASM prover) and verify them with the
[`algorand-ultrahonk`](../algorand-ultrahonk) AVM verifier.

The SDK bundles the `deposit`, `spend_2x2` and `withdraw` circuits from
`circuit/` as compiled ACIR artifacts with their bb 6.0.0 `evm`-target
verification keys.

## Install

The package is currently private. Inside this repository:

```sh
cd algorand
pnpm install
```

The published package will depend on `@aztec-foundation/bb.js@6.0.0` and
`@noir-lang/noir_js@1.0.0` exactly, and take `algosdk`, `@algosdk/future` and
`algorand-ultrahonk` as peer dependencies.

## Quick start

```ts
import { buildVerificationGroup, circuits, createProver } from 'algorand-ultrahonk-sdk'

const prover = await createProver({ threads: 1 })
try {
  const proof = await prover.deposit({
    outOwnerHash: '0x29d4…',
    outAmount: 25n,
    outBlinding: '0x0bb9',
    outOwnerChainAddress: '0x1485…',
    utxoLeaf: '0x0dea…',
    depositAmount: 25n,
  })

  // Fast local check. The security check is the on-chain verifier.
  const verified = await prover.verifyLocal({ ...proof, verificationKey: circuits.deposit.vk })

  // Build the verification group. Append your application calls, then execute
  // or simulate it yourself.
  const { group, verifierAddress, plan, rejectionReason } = await buildVerificationGroup({
    algod,
    verificationKey: circuits.deposit.vk,
    proof: proof.proof,
    publicInputs: proof.publicInputs,
    feePayer,
  })
} finally {
  await prover.dispose()
}
```

## API

### `createProver(options?)`

Creates a prover. The bb.js backend is initialized lazily on the first prove or
verify call and reused until `dispose()`.

```ts
type ProverOptions = {
  threads?: number       // worker threads; defaults to bb.js's choice
  backend?: BackendType  // force bb.js's backend, e.g. BackendType.Wasm in tests
  crsPath?: string       // where bb.js downloads or caches the CRS
  srsSize?: number       // G1 points to initialize for WASM backends
}
```

### Proving

`prover.prove(circuit, inputs)` proves any artifact, and `prover.deposit`,
`prover.spend2x2` and `prover.withdraw` take typed inputs for the bundled
circuits. Fields are `0x`-prefixed hex strings and `u64`s are `bigint`s.

```ts
type Proof = {
  proof: Uint8Array          // as written by `bb prove`
  publicInputs: Uint8Array   // concatenated 32-byte big-endian field elements
}
```

Pass `{ witness }` to `prove` to skip Noir execution and prove an existing
gzipped witness.

### `verifyLocal({ proof, publicInputs, verificationKey })`

Verifies with bb.js using the circuit's verification key and returns a boolean.
A malformed proof or key returns `false`; a backend failure throws. This is a
convenience for tests and pre-submit checks, not the protocol's security check.

### `buildVerificationGroup(options)`

Assembles the `HonkVerifier` and `BudgetDonor` logic sigs (bundled as TEAL by
`algorand-ultrahonk`) and returns the verifier group:

```ts
type VerificationGroup = {
  group: TransactionComposer
  verifierAddress: Address
  plan: VerifyGroupPlan
  rejectionReason(error: Error): string | undefined
}
```

The group contains the proof-chunk donors, the verifier transaction and the fee
payer. Add your application calls to `group`, then execute or simulate it. A
rejected proof is a failed group execution; use `rejectionReason` to tell a
verifier assert from an infrastructure failure.

For the privacy pool, this group is only the verify-and-stage half: add the
pool's `stageDeposit`, `stageSpend` or `stageWithdraw` call to it. The
TEE-attested `deposit`, `spend` or `withdraw` apply call is submitted in a
separate group. Spend and withdrawal apply calls touch more resources than the
legacy eight-reference limit allows, so they use an AVM access list and the
composer must have `populateAppCallResources = false`; see the pool contract
section in the repository's `DEV_README.md` for the resource list.

The SDK validates the verification key's layout and that the public inputs have
the length the key declares, and throws `VerificationKeyMismatchError` or
`PublicInputsLengthError` otherwise.

### Pool notes, Merkle paths and the verifier note

The pool's witnesses need the same hashes the contract and the circuits use, so
the SDK bundles them instead of leaving each caller to reimplement them:

```ts
import {
  addressField, addressLimbs,
  buildDepositInputs, buildSpend2x2Inputs, buildWithdrawInputs,
  encodePublicInputs, decodePublicInputs,
  emptyRoot, merklePath, merkleNode, merkleRoot, noteCommitment, noteNullifier,
  ownerHash, PoolTree, rootFromPath, zeroSubtreeRoots,
  avmPoseidon2Hash, permutationT3, permutationT8,
} from 'algorand-ultrahonk-sdk'
```

- `poseidon2.ts` implements the AVM's `poseidon2 BN254t2` Merkle-Damgard hash
  (`avmPoseidon2Hash`) and the Noir `t3`/`t8` permutations the note commitment
  and nullifier use. Its parameter tables are generated from
  `circuit/pool/src/avm_poseidon2.nr` and the pinned `taceo-poseidon2` crate, and
  are checked in CI with `pnpm check:poseidon2-params`.
- `pool.ts` builds note commitments, nullifiers, Merkle levels and paths, and a
  `PoolTree` mirror of the contract's leaf list. The `build*Inputs` helpers turn
  notes and a tree into the typed circuit inputs, and
  `encodePublicInputs`/`decodePublicInputs` read and write the 32-byte field
  element layout the pool's stage call reads out of the verifier transaction's
  note.

## Compatibility

Proving uses `verifierTarget: 'evm'` (Keccak transcript) on every bb.js call, so
proofs verify against the on-chain verifier. The toolchain is pinned:

| Tool | Version |
| --- | --- |
| `nargo` | 1.0.0 |
| `bb` | 6.0.0 |
| `@aztec-foundation/bb.js` | 6.0.0 |
| `@noir-lang/noir_js` | 1.0.0 |

`pnpm test` checks that bb.js derives exactly the committed verification keys.

## Browser proving

bb.js uses single-threaded WASM in browsers unless the page is served with COOP
and COEP headers, in which case it uses multi-threaded WASM. The first proof
downloads the CRS from Aztec's CDN and caches it in IndexedDB; pass `crsPath` or
`srsSize` to override. On-chain group building works in browsers too: it only
needs an algod HTTP client.

## Tests and artifacts

```sh
mise run test:sdk             # WASM proving, VK parity, local verification, pool hashes
mise run test:sdk:localnet    # prove then execute/simulate against LocalNet
mise run check:sdk-artifacts  # fail if circuits/ is out of date with circuit/
mise run build:sdk-artifacts  # regenerate circuits/ with nargo 1.0.0 + bb 6.0.0
pnpm check:poseidon2-params   # fail if the Poseidon2 tables drift from their sources
```

The committed artifacts live in `circuits/<circuit>/`, and
`src/circuits.generated.ts` is generated from them. `Prover.toml`-derived public
input fixtures live in `test/fixtures/`; a Rust test in
`proving/tests/sdk_public_inputs.rs` keeps them honest.
