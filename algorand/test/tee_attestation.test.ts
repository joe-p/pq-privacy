import { ABIMethod } from 'algosdk'
import { describe, expect, it } from 'vitest'
import {
  encodeTeeAttestationMessage,
  ED25519_SIGNATURE_SIZE,
  POOL_TEE_METHODS,
  TEE_ATTESTATION_DOMAIN,
  teeAttestationDigest,
  teeAttestationNote,
  FIELD_ELEMENT_SIZE,
} from '../src/tee-sender'

/**
 * The attestation encoding is the interface with `sgx-app`: the enclave signs
 * `provekit.rs::encode_message` and the logic sig rebuilds the same bytes. These
 * vectors pin the layout so a change on either side cannot go unnoticed.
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

  it('carries the signature before the public inputs', () => {
    const signature = new Uint8Array(ED25519_SIGNATURE_SIZE).fill(0x7f)
    const publicInputs = new Uint8Array(32).fill(0x02)

    const note = teeAttestationNote({ signature, publicInputs })

    expect(note.length).toBe(ED25519_SIGNATURE_SIZE + publicInputs.length)
    expect(note.subarray(0, ED25519_SIGNATURE_SIZE)).toEqual(signature)
    expect(note.subarray(ED25519_SIGNATURE_SIZE)).toEqual(publicInputs)
    expect(() => teeAttestationNote({ signature: new Uint8Array(63), publicInputs })).toThrow(/signature/)
  })

  it('authorizes the pool methods by their ARC-4 selectors', () => {
    // The logic sig maps a selector to the verifier-key digest of the circuit the
    // method expects, so these signatures are what `bootstrap`ed calls carry.
    expect(
      Object.fromEntries(
        Object.entries(POOL_TEE_METHODS).map(([name, signature]) => [
          name,
          Buffer.from(ABIMethod.fromSignature(signature).getSelector()).toString('hex'),
        ]),
      ),
    ).toEqual({
      deposit: 'c8e5f4f3',
      spend: '9fd61e49',
      withdraw: '6b3c87d9',
    })
  })
})
