# ProveKit privacy-pool UTXO demo

## Protocol Overview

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

Bob's client now sends his ProveKit proof to the TEE service. This does NOT require transmission of any private information. Each TEE returns a hybrid signature (currently Ed25519 + ML-DSA65) that attests to this verification. The pool is bootstrapped with an N-of-M TEE threshold, so a statement commits only after N distinct TEE verifiers attest to it.

#### Step Four: Call Algorand Contracts

Now with the local ultrahonk proof and TEE attestations of the ProveKit verification, Bob's client can call the contracts in two phases. There are three contracts involved:

- Ultrahonk verifier lsig: Verifies the ultrahonk proof in the first group.
- Pool app: In the first group it stages the proof's public inputs under the attestation digest; in the second phase each TEE verifier's call records one attestation, and the call that reaches the bootstrap threshold consumes that pending statement, matches it to the TEE-attested digest, ensures the utxos haven't already been spent, adds new UTXOs to the tree and updates the root.
- TEE signature verifies lsig: In the second phase, each logic sig verifies its enclave's signature over the attestation digest.

The first group is permissionless: anyone can submit the proof and pay the pending-box MBR. The second phase is authorized by N distinct bootstrapped TEE verifiers; the committing call refunds that MBR when it applies the statement. This keeps proof verification, TEE attestation and tree updates independent without changing the public inputs or the circuits.

### Sequence Diagram

```mermaid
sequenceDiagram
    actor Alice
    actor Bob
    participant Client as Bob's Local Device
    participant Contracts@{ "type" : "collections" }
    participant TEEs@{ "type" : "collections" } as N-of-M enclave quorum
    Note over TEEs: Each generates a PQ hybrid keypair<br>Scheme(s) must be verifiable by AVM
    loop chain follower
        Client-->Contracts: Construct utxo merkle tree
    end
    Alice->Bob: Established communication channel<br>Off-chain for cost and simplicity (signal, matrix, etc.)<br>On-chain for fully non-interactive
    Bob->>Alice: Shares the following with Alice:<br>Public spend key: signing key capable of unlinkable re-randomization<br>Public view key: PQ KEM<br>HASH(owner_secret_preimage)
    Note over Alice: Interacts with chain (this flow) to create UTXOs for Bob
    Alice->>Bob: utxo secrets encrypted for Bob's view key
    Bob->>Client: utxo secrets<br>signature from stealth key (derived from spend key)<br>owner_secret_preimage
    Note over Client: ZK proofs of UTXO spends via ProveKit (PQ) + Ultrahonk (ECC)<br>Secrets never leave local device
    loop Enclave proof verification
        Client->>TEEs: ProveKit Proof
        TEEs->>Client: Signature(s) that attests to proof verification
    end
    Client->>Contracts: ultrahonk verifier + stage call
    loop Enclave signature verification
        Client->>Contracts: enclave signature lsigs + one attest call per enclave
    end
    Note over Contracts: Once threshold is met state progresses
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
- Isogeny-based (i.e. SQISign and PRISM) variants that enable key rerandomization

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

## Development

See [DEV_README.md](./DEV_README.md) for implementation and development information
