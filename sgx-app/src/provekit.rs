//! ProveKit verification and the message the enclave signs over a proof.
//!
//! A request supplies a serialized ProveKit verifier key (`verifier.pkv`), a
//! serialized `NoirProof` (`proof.np`) and the proof's **public inputs** as
//! 32-byte big-endian field elements. The proof is accepted only when its
//! embedded public inputs exactly match the supplied public inputs and the
//! verifier key accepts the proof. Private witness signals are never sent,
//! compared, or signed.
//!
//! The verifier key is caller-supplied, so the enclave does not decide which
//! circuit is valid. Instead the signed message commits to
//! `sha256(verifier.pkv)`. Relying parties must pin the digest of the verifier
//! key they expect; otherwise a caller could ask the enclave to verify against
//! a key for an unrelated (or trivial) circuit.
//!
//! The signed message is a domain-separated envelope over only public data, and
//! the enclave signs its **SHA-512/256 digest** rather than the envelope itself:
//!
//! ```text
//! sha512_256(
//!     "pq-privacy/sgx-app/provekit-verify/v3"
//!     sha256(verifier.pkv)
//!     u32be public_input_count || public inputs (32 bytes each)
//! )
//! ```
//!
//! Signing the 32 byte digest keeps the signed input fixed-size however large
//! the public statement grows, and lets an on-chain verifier hash the rebuilt
//! envelope with a single `sha512_256` opcode. The digest preimage still carries
//! the domain tag, so signatures stay domain separated.
//!
//! The proof bytes are deliberately not part of the signed message. The enclave
//! verifies the proof off-chain and then attests to the public statement it
//! proves. This lets an on-chain contract reconstruct and verify the signature
//! from public inputs alone, without transmitting the proof or revealing any
//! private witness signals.

use {
    anyhow::{bail, Context, Result},
    ark_ff::{BigInteger, PrimeField},
    provekit_common::{file, FieldElement, NoirProof, Verifier},
    provekit_verifier::Verify,
    sha2::{Digest, Sha256, Sha512_256},
    std::io::Read,
};

/// Domain tag for the message signed after successful verification.
pub const MESSAGE_DOMAIN: &[u8] = b"pq-privacy/sgx-app/provekit-verify/v3";

/// Maximum accepted serialized verifier key size on the wire (4 MiB).
pub const MAX_VERIFIER_KEY_LEN: usize = 4 * 1024 * 1024;
/// Maximum accepted serialized ProveKit proof size on the wire (8 MiB).
pub const MAX_PROOF_LEN: usize = 8 * 1024 * 1024;
/// Maximum accepted public-input blob size (1 MiB = 32K field elements).
pub const MAX_PUBLIC_INPUTS_LEN: usize = 1024 * 1024;

/// Maximum accepted decompressed verifier key size (16 MiB).
const MAX_DECOMPRESSED_VERIFIER_KEY_LEN: usize = 16 * 1024 * 1024;
/// Maximum accepted decompressed proof size (16 MiB).
///
/// The `.pkv` and `.np` formats are zstd/xz-compressed, so an untrusted input
/// could be a small compression bomb. Bound the decompressed output before
/// handing it to the ProveKit decoder.
const MAX_DECOMPRESSED_PROOF_LEN: usize = 16 * 1024 * 1024;
/// ProveKit's binary file header: 8-byte magic + 8-byte format + 2x u16 version.
const PROVEKIT_FILE_HEADER_LEN: usize = 20;

/// Verify a serialized ProveKit proof against a caller-supplied verifier key.
///
/// On success, returns the domain-separated message whose digest the enclave
/// signs. The message contains only the verifier-key digest and the proof's
/// public inputs. The caller must sign `attestation_digest(&message)` with the
/// hybrid key and return both the message and signatures to the client.
pub fn verify_and_encode(
    verifier_key: &[u8],
    proof_bytes: &[u8],
    public_inputs: &[u8],
) -> Result<Vec<u8>> {
    if verifier_key.is_empty() {
        bail!("verifier key is empty");
    }
    if verifier_key.len() > MAX_VERIFIER_KEY_LEN {
        bail!(
            "verifier key is {} bytes, maximum is {MAX_VERIFIER_KEY_LEN}",
            verifier_key.len()
        );
    }
    if proof_bytes.is_empty() {
        bail!("proof is empty");
    }
    if proof_bytes.len() > MAX_PROOF_LEN {
        bail!(
            "proof is {} bytes, maximum is {MAX_PROOF_LEN}",
            proof_bytes.len()
        );
    }
    if public_inputs.len() > MAX_PUBLIC_INPUTS_LEN {
        bail!(
            "public inputs are {} bytes, maximum is {MAX_PUBLIC_INPUTS_LEN}",
            public_inputs.len()
        );
    }
    // 32 is a power of two, so this is the MSRV-compatible spelling of
    // `len() % 32 != 0` (`usize::is_multiple_of` needs Rust 1.87).
    if public_inputs.len() & 31 != 0 {
        bail!(
            "public inputs are {} bytes, which is not a multiple of 32",
            public_inputs.len()
        );
    }

    ensure_bounded_decompression(
        verifier_key,
        MAX_DECOMPRESSED_VERIFIER_KEY_LEN,
        "decompressed verifier key",
    )?;
    let mut verifier: Verifier =
        file::deserialize(verifier_key).context("decoding ProveKit verifier key")?;

    ensure_bounded_decompression(
        proof_bytes,
        MAX_DECOMPRESSED_PROOF_LEN,
        "decompressed proof",
    )?;
    let proof: NoirProof =
        file::deserialize(proof_bytes).context("decoding serialized ProveKit proof")?;

    let expected_elements: Vec<[u8; 32]> = proof
        .public_inputs
        .0
        .iter()
        .map(field_element_bytes)
        .collect();
    let supplied_elements: Vec<[u8; 32]> = public_inputs
        .chunks_exact(32)
        .map(|chunk| <[u8; 32]>::try_from(chunk).expect("chunk is exactly 32 bytes"))
        .collect();

    if supplied_elements.len() != expected_elements.len() {
        bail!(
            "public input count mismatch: got {}, proof has {}",
            supplied_elements.len(),
            expected_elements.len()
        );
    }
    if let Some(index) = supplied_elements
        .iter()
        .zip(&expected_elements)
        .position(|(supplied, expected)| supplied != expected)
    {
        bail!("public input {index} does not match the proof's public input");
    }

    verifier
        .verify(&proof)
        .context("ProveKit proof verification failed")?;

    let key_digest: [u8; 32] = Sha256::digest(verifier_key).into();
    Ok(encode_message(&key_digest, &supplied_elements))
}

/// SHA-512/256 digest of an encoded message: the bytes both signatures cover.
///
/// The Algorand logic sig recomputes this digest with `sha512_256` and calls
/// `ed25519verify_bare` over it, so this must stay SHA-512/256 - not SHA-256,
/// and not truncated SHA-512.
pub fn attestation_digest(message: &[u8]) -> [u8; 32] {
    Sha512_256::digest(message).into()
}

/// Encode the canonical message whose digest is signed after a successful
/// verification.
fn encode_message(key_digest: &[u8; 32], public_inputs: &[[u8; 32]]) -> Vec<u8> {
    let capacity = MESSAGE_DOMAIN.len() + key_digest.len() + 4 + public_inputs.len() * 32;

    let mut message = Vec::with_capacity(capacity);
    message.extend_from_slice(MESSAGE_DOMAIN);
    message.extend_from_slice(key_digest);
    message.extend_from_slice(&(public_inputs.len() as u32).to_be_bytes());
    for element in public_inputs {
        message.extend_from_slice(element);
    }
    message
}

/// Encode one BN254 field element as its 32-byte big-endian encoding.
fn field_element_bytes(value: &FieldElement) -> [u8; 32] {
    let bytes = value.into_bigint().to_bytes_be();
    debug_assert!(bytes.len() <= 32);
    let mut element = [0u8; 32];
    element[32 - bytes.len()..].copy_from_slice(&bytes);
    element
}

/// Reject a compressed input whose decompressed form is unreasonably large.
///
/// `file::deserialize` performs the actual decode; this pass only bounds the
/// zstd/xz output so a malicious request cannot exhaust enclave memory. Invalid
/// headers and unknown compression formats are left for `file::deserialize` to
/// report.
fn ensure_bounded_decompression(blob: &[u8], max: usize, what: &str) -> Result<()> {
    if blob.len() <= PROVEKIT_FILE_HEADER_LEN {
        return Ok(());
    }

    let compressed = &blob[PROVEKIT_FILE_HEADER_LEN..];
    if compressed.len() < 6 {
        return Ok(());
    }

    let mut decompressed = Vec::new();
    if compressed[..4] == [0x28, 0xb5, 0x2f, 0xfd] {
        // zstd
        let mut decoder = zstd::stream::read::Decoder::new(std::io::Cursor::new(compressed))
            .with_context(|| format!("initializing zstd decoder for {what}"))?;
        read_capped(&mut decoder, max, &mut decompressed, what)?;
    } else if compressed[..6] == [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00] {
        // xz
        let mut decoder = xz2::read::XzDecoder::new(std::io::Cursor::new(compressed));
        read_capped(&mut decoder, max, &mut decompressed, what)?;
    }

    Ok(())
}

fn read_capped(reader: &mut impl Read, max: usize, output: &mut Vec<u8>, what: &str) -> Result<()> {
    let mut limited = reader.take(max as u64 + 1);
    limited
        .read_to_end(output)
        .with_context(|| format!("decompressing {what}"))?;
    if output.len() > max {
        bail!("{what} exceeds {max} bytes");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_contains_only_public_data() {
        let digest = [0xAAu8; 32];
        let public_inputs = [[0x11u8; 32], [0x22u8; 32]];

        let message = encode_message(&digest, &public_inputs);

        assert!(message.starts_with(MESSAGE_DOMAIN));
        assert!(contains(&message, &digest));
        assert!(contains(&message, &public_inputs[0]));
        assert!(contains(&message, &public_inputs[1]));
        assert_eq!(
            message.len(),
            MESSAGE_DOMAIN.len() + 32 + 4 + public_inputs.len() * 32,
            "the signed message must not contain proof bytes"
        );

        let changed = encode_message(&[0xBBu8; 32], &public_inputs);
        assert_ne!(message, changed);
    }

    #[test]
    fn signature_covers_the_sha512_256_digest() {
        // Pinned cross-language vector: `algorand/test/tee_attestation.test.ts`
        // asserts the same digest for the same envelope, so a mismatch in the
        // domain tag, layout or hash function fails on both sides.
        let message = encode_message(&[0xAAu8; 32], &[[0x11u8; 32], [0x22u8; 32]]);
        let digest = attestation_digest(&message);

        assert_eq!(
            to_hex(&digest),
            "83ca86512931d34a921ee0639a8ba491adccd1fba3236085e9d5a520e5086827",
            "digest vector changed: sgx-app and the TeeVerifier logic sig disagree"
        );
        assert_ne!(digest, attestation_digest(b""));
    }

    fn to_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn rejects_malformed_requests_before_decoding() {
        let error = verify_and_encode(b"", b"not a proof", &[]).unwrap_err();
        assert!(
            error.to_string().contains("verifier key is empty"),
            "an empty verifier key must be rejected: {error:#}"
        );

        let error = verify_and_encode(b"not a key", b"", &[]).unwrap_err();
        assert!(
            error.to_string().contains("proof is empty"),
            "an empty proof must be rejected: {error:#}"
        );

        let error = verify_and_encode(b"not a key", b"not a proof", &[0u8; 31]).unwrap_err();
        assert!(
            error.to_string().contains("multiple of 32"),
            "public inputs that are not whole field elements must be rejected: {error:#}"
        );
    }

    #[test]
    fn rejects_compression_bomb_inputs() {
        // 17 MiB of zeros compresses to a tiny zstd payload.
        let bomb = decompression_bomb();
        assert!(
            ensure_bounded_decompression(&bomb, 16 * 1024 * 1024, "test input").is_err(),
            "compression bomb must be rejected"
        );

        // The same bytes pass under a large enough limit.
        assert!(
            ensure_bounded_decompression(&bomb, 32 * 1024 * 1024, "test input").is_ok(),
            "non-bomb input should decompress"
        );
    }

    fn decompression_bomb() -> Vec<u8> {
        let zeros = vec![0u8; 17 * 1024 * 1024];
        let compressed = zstd::stream::encode_all(zeros.as_slice(), 3).unwrap();
        let mut blob = vec![0u8; PROVEKIT_FILE_HEADER_LEN];
        blob.extend_from_slice(&compressed);
        blob
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack
            .windows(needle.len())
            .any(|window| window == needle)
    }
}
