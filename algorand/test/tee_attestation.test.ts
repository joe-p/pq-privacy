import { ABIMethod } from 'algosdk'
import { describe, expect, it } from 'vitest'
import {
  encodeTeeAttestationMessage,
  ED25519_SIGNATURE_SIZE,
  POOL_STAGE_METHODS,
  POOL_TEE_METHODS,
  poolAllowedMethods,
  TEE_ATTESTATION_DOMAIN,
  TEE_ATTESTATION_DIGEST_SIZE,
  teeAttestationDigest,
  teeAttestationNote,
  FIELD_ELEMENT_SIZE,
} from '../src/tee-verifier'

/**
 * The attestation encoding is the interface between `sgx-app` and the Algorand
 * contracts: the enclave signs the SHA-512/256 digest of
 * `provekit.rs::encode_message`, the logic sig verifies the signature over the
 * digest in the note, and the pool rebuilds the message to check the digest.
 * These vectors pin the layout so a change on either side cannot go unnoticed.
 */
describe('TEE attestation encoding', () => {
  it('uses the enclave domain tag', () => {
    expect(new TextDecoder().decode(TEE_ATTESTATION_DOMAIN)).toBe('pq-privacy/sgx-app/provekit-verify/v3')
  })

  it('encodes the signed statement exactly as the enclave does', () => {
    const verifierKeyDigest = new Uint8Array(32).fill(0xab)
    const publicInputs = new Uint8Array(64).fill(0x01)

    const message = encodeTeeAttestationMessage({ verifierKeyDigest, publicInputs })

    // domain || sha256(verifier.pkv) || u32be public input count || public inputs
    const expected =
      Buffer.from('pq-privacy/sgx-app/provekit-verify/v3').toString('hex') +
      'ab'.repeat(32) +
      '00000002' +
      '01'.repeat(64)
    expect(Buffer.from(message).toString('hex')).toBe(expected)
  })

  it('hashes the statement with SHA-512/256 to produce the enclave signature input', () => {
    // Pinned cross-language vector: `sgx-app/src/provekit.rs`
    // (`signature_covers_the_sha512_256_digest`) asserts the same digest for the
    // same envelope, so a mismatch in the tag, layout or hash fails on both
    // sides. `sha512-256` is the AVM's `sha512_256`, not truncated SHA-512.
    const message = encodeTeeAttestationMessage({
      verifierKeyDigest: new Uint8Array(32).fill(0xaa),
      publicInputs: new Uint8Array([...new Uint8Array(32).fill(0x11), ...new Uint8Array(32).fill(0x22)]),
    })

    const digest = teeAttestationDigest(message)

    expect(digest.length).toBe(32)
    expect(Buffer.from(digest).toString('hex')).toBe(
      '83ca86512931d34a921ee0639a8ba491adccd1fba3236085e9d5a520e5086827',
    )
  })

  it('encodes the public input count as a big-endian uint32', () => {
    const publicInputs = new Uint8Array(FIELD_ELEMENT_SIZE * 12)
    const message = encodeTeeAttestationMessage({ verifierKeyDigest: new Uint8Array(32), publicInputs })
    const countOffset = TEE_ATTESTATION_DOMAIN.length + FIELD_ELEMENT_SIZE
    expect(Buffer.from(message.subarray(countOffset, countOffset + 4)).toString('hex')).toBe('0000000c')
  })

  it('rejects a digest or public inputs of the wrong shape', () => {
    expect(() =>
      encodeTeeAttestationMessage({ verifierKeyDigest: new Uint8Array(31), publicInputs: new Uint8Array(32) }),
    ).toThrow(/verifier key digest/)
    expect(() =>
      encodeTeeAttestationMessage({ verifierKeyDigest: new Uint8Array(32), publicInputs: new Uint8Array(33) }),
    ).toThrow(/multiple of 32/)
  })

  it('carries the signature before the digest, and nothing else', () => {
    const signature = new Uint8Array(ED25519_SIGNATURE_SIZE).fill(0x7f)
    const digest = new Uint8Array(TEE_ATTESTATION_DIGEST_SIZE).fill(0x02)

    const note = teeAttestationNote({ signature, digest })

    expect(note.length).toBe(ED25519_SIGNATURE_SIZE + TEE_ATTESTATION_DIGEST_SIZE)
    expect(note.subarray(0, ED25519_SIGNATURE_SIZE)).toEqual(signature)
    expect(note.subarray(ED25519_SIGNATURE_SIZE)).toEqual(digest)
    expect(() => teeAttestationNote({ signature: new Uint8Array(63), digest })).toThrow(/signature/)
    expect(() => teeAttestationNote({ signature, digest: new Uint8Array(31) })).toThrow(/digest/)
  })

  it('encodes the pool\'s method pinning as selector || sha256(verifier key)', () => {
    const methods = [
      { signature: POOL_TEE_METHODS.deposit, verifierKeyDigest: new Uint8Array(32).fill(0xd0) },
      { signature: POOL_TEE_METHODS.spend, verifierKeyDigest: new Uint8Array(32).fill(0x51) },
    ]

    const allowed = poolAllowedMethods(methods)

    // Each circuit contributes its stage selector and its apply selector, both
    // pinned to that circuit's verifier-key digest.
    expect(Buffer.from(allowed).toString('hex')).toBe(
      '65940475' +
        'd0'.repeat(32) +
        '3625e4eb' +
        'd0'.repeat(32) +
        'ac02da77' +
        '51'.repeat(32) +
        'e9ce8aa9' +
        '51'.repeat(32),
    )
    expect(() =>
      poolAllowedMethods([{ signature: POOL_TEE_METHODS.deposit, verifierKeyDigest: new Uint8Array(31) }]),
    ).toThrow(/verifier key digest/)
  })

  it('authorizes the pool methods by their ARC-4 selectors', () => {
    // The logic sig allows exactly these selectors, so these are the only methods
    // a TEE call can carry.
    expect(
      Object.fromEntries(
        Object.entries(POOL_TEE_METHODS).map(([name, signature]) => [
          name,
          Buffer.from(ABIMethod.fromSignature(signature).getSelector()).toString('hex'),
        ]),
      ),
    ).toEqual({
      deposit: '3625e4eb',
      spend: 'e9ce8aa9',
      withdraw: 'c7fcfc08',
    })
  })

  it('pins each apply method to a stage method for the same circuit', () => {
    expect(
      Object.fromEntries(
        Object.entries(POOL_STAGE_METHODS).map(([name, signature]) => [
          name,
          Buffer.from(ABIMethod.fromSignature(signature).getSelector()).toString('hex'),
        ]),
      ),
    ).toEqual({
      deposit: '65940475',
      spend: 'ac02da77',
      withdraw: '23158b7f',
    })
  })
})
