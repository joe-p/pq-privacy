import { VerificationKeyMismatchError } from './errors.js'

/** The pairing point object's limbs, counted as public inputs in the key but carried in the proof */
export const PAIRING_POINTS_SIZE = 8
/** Three 32-byte header field elements followed by the 28 precomputed G1 commitments */
export const VERIFICATION_KEY_LENGTH = 3 * 32 + 28 * 64

function readUint64BE(bytes: Uint8Array, offset: number): number {
  const view = new DataView(bytes.buffer, bytes.byteOffset + offset, 8)
  const value = view.getBigUint64(0)
  if (value > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new VerificationKeyMismatchError(`verification key header value at ${offset} is too large`)
  }
  return Number(value)
}

/** Check the verification key has the layout the on-chain verifier expects */
export function checkVerificationKey(vk: Uint8Array): void {
  if (vk.length !== VERIFICATION_KEY_LENGTH) {
    throw new VerificationKeyMismatchError(
      `verification key is ${vk.length} bytes, expected ${VERIFICATION_KEY_LENGTH}`,
    )
  }
  for (let element = 0; element < 3; element++) {
    if (vk.subarray(element * 32, element * 32 + 24).some((byte) => byte !== 0)) {
      throw new VerificationKeyMismatchError(`verification key header element ${element} does not fit in 8 bytes`)
    }
  }
}

/** log2 of the circuit's gate count, read from the verification key */
export function logNFromVerificationKey(vk: Uint8Array): number {
  return readUint64BE(vk, 24)
}

/** The number of circuit public inputs, excluding the pairing point limbs */
export function publicInputCountFromVerificationKey(vk: Uint8Array): number {
  const count = readUint64BE(vk, 56)
  if (count < PAIRING_POINTS_SIZE) {
    throw new VerificationKeyMismatchError(
      `verification key declares ${count} public inputs, fewer than the ${PAIRING_POINTS_SIZE} pairing point limbs`,
    )
  }
  return count - PAIRING_POINTS_SIZE
}
