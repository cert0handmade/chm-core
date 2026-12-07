/**
 * Frozen golden test vectors for @chm/core and driver compatibility.
 * Do not mutate existing vectors; only append new versions to preserve backwards compatibility.
 */

export const MINIMAL_PNG_HEX =
  '89504e470d0a1a0a' +
  '0000000d49484452000000010000000108060000001f15c489' +
  '0000000a49444154789c63000100000500010d0a2db4' +
  '0000000049454e44ae426082';

export const CANONICAL_CBOR_VECTORS = [
  {
    name: 'integer-key-map-sorted',
    inputEntries: [
      [10, 'b'],
      [2, 'a'],
      [99, 12345],
    ] as Array<[number, number | string]>,
    expectedHex: 'a30261610a61621863193039',
  },
] as const;

export const TEXT_CANONICAL_VECTORS = [
  {
    name: 'crlf-and-nfc-normalization',
    raw: 'Line1\r\nCafe\u0301\r\n',
    expectedNormalized: 'Line1\nCaf\u00e9\n',
  },
] as const;

export function fromHex(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}
