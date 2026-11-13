import { describe, expect, it } from 'vitest'
import { bytes32ToField, bytesToHex, fieldToBytes32, hexToBytes } from '../../src/index.js'

describe('byte helpers', () => {
  it('round-trips a field element through its 32-byte word', () => {
    const field = '0x0bb9'
    const bytes = fieldToBytes32(field)
    expect(bytes.length).toBe(32)
    expect(bytes32ToField(bytes)).toBe(`0x${'0'.repeat(60)}0bb9`)
  })

  it('parses prefixed and bare hex', () => {
    expect(Array.from(hexToBytes('0x0bb9'))).toEqual([0x0b, 0xb9])
    expect(Array.from(hexToBytes('0bb9'))).toEqual([0x0b, 0xb9])
    expect(bytesToHex(new Uint8Array([0x0b, 0xb9]))).toBe('0x0bb9')
  })

  it('rejects malformed hex', () => {
    expect(() => hexToBytes('0xabc')).toThrow()
    expect(() => hexToBytes('0xzz')).toThrow()
  })

  it('rejects fields wider than 32 bytes', () => {
    expect(() => fieldToBytes32(`0x${'f'.repeat(66)}`)).toThrow()
  })
})
