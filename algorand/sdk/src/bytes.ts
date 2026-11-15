/** Convert bytes to 0x-prefixed hex */
export function bytesToHex(bytes: Uint8Array): `0x${string}` {
  let hex = '0x'
  for (const byte of bytes) hex += byte.toString(16).padStart(2, '0')
  return hex as `0x${string}`
}

/** Convert 0x-prefixed or bare hex to bytes */
export function hexToBytes(hex: string): Uint8Array {
  const bare = hex.startsWith('0x') || hex.startsWith('0X') ? hex.slice(2) : hex
  if (bare.length % 2 !== 0) throw new Error(`hex value has an odd number of digits: ${hex}`)
  if (!/^[0-9a-fA-F]*$/.test(bare)) throw new Error(`invalid hex value: ${hex}`)

  const bytes = new Uint8Array(bare.length / 2)
  for (let i = 0; i < bytes.length; i++) bytes[i] = Number.parseInt(bare.slice(i * 2, i * 2 + 2), 16)
  return bytes
}

/** Convert a field element's hex to its 32-byte big-endian encoding, left-padding short values */
export function fieldToBytes32(field: string): Uint8Array {
  const bare = field.startsWith('0x') || field.startsWith('0X') ? field.slice(2) : field
  if (bare.length > 64) throw new Error(`field element is wider than 32 bytes: ${field}`)
  return hexToBytes(bare.padStart(64, '0'))
}

/** Convert a 32-byte big-endian field element to 0x-prefixed hex */
export function bytes32ToField(bytes: Uint8Array): `0x${string}` {
  if (bytes.length !== 32) throw new Error(`expected a 32-byte field element, got ${bytes.length} bytes`)
  return bytesToHex(bytes)
}

/** Concatenate byte arrays */
export function concatBytes(chunks: Uint8Array[]): Uint8Array {
  const length = chunks.reduce((total, chunk) => total + chunk.length, 0)
  const bytes = new Uint8Array(length)
  let offset = 0
  for (const chunk of chunks) {
    bytes.set(chunk, offset)
    offset += chunk.length
  }
  return bytes
}
