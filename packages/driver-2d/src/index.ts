import { concatBytes, sha256, type CHMDriver, type Layer1Exact } from '../../core/src/index.ts';

const PNG_SIG = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const CHMP_TYPE = new Uint8Array([0x63, 0x48, 0x4d, 0x70]); // "cHMp" (ancillary, private, safe-to-copy: false)

const crcTable = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(bytes: Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    c = crcTable[(c ^ bytes[i]!) & 0xff]! ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

interface PngChunk {
  type: string;
  data: Uint8Array;
  raw: Uint8Array;
}

function parsePngChunks(bytes: Uint8Array): PngChunk[] {
  if (bytes.length < 8) throw new Error('Invalid PNG: too short');
  for (let i = 0; i < 8; i++) {
    if (bytes[i] !== PNG_SIG[i]) throw new Error('Invalid PNG signature');
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const chunks: PngChunk[] = [];
  let offset = 8;
  while (offset + 12 <= bytes.length) {
    const length = view.getUint32(offset, false);
    const end = offset + 12 + length;
    if (end > bytes.length) throw new Error('Invalid PNG: truncated chunk');
    const type = String.fromCharCode(
      bytes[offset + 4]!,
      bytes[offset + 5]!,
      bytes[offset + 6]!,
      bytes[offset + 7]!
    );
    chunks.push({
      type,
      data: bytes.subarray(offset + 8, offset + 8 + length),
      raw: bytes.subarray(offset, end),
    });
    offset = end;
    if (type === 'IEND') break;
  }
  return chunks;
}

function buildPngChunk(typeBytes: Uint8Array, data: Uint8Array): Uint8Array {
  const chunk = new Uint8Array(12 + data.length);
  const view = new DataView(chunk.buffer);
  view.setUint32(0, data.length, false);
  chunk.set(typeBytes, 4);
  chunk.set(data, 8);
  const crc = crc32(chunk.subarray(4, 8 + data.length));
  view.setUint32(8 + data.length, crc, false);
  return chunk;
}

export const driver2d: CHMDriver = {
  id: 'driver-2d',
  supportedFormats: ['image/png'],

  canHandle(headerBytes: Uint8Array): boolean {
    if (headerBytes.length < 8) return false;
    for (let i = 0; i < 8; i++) {
      if (headerBytes[i] !== PNG_SIG[i]) return false;
    }
    return true;
  },

  async extractProofData(bytes: Uint8Array): Promise<{ l1: Layer1Exact }> {
    const chunks = parsePngChunks(bytes);
    // Canonical PNG stream excludes any existing cHMp proof chunks
    const canonicalParts: Uint8Array[] = [PNG_SIG];
    for (const c of chunks) {
      if (c.type !== 'cHMp') canonicalParts.push(c.raw);
    }
    const root = await sha256(concatBytes(...canonicalParts));
    return { l1: { alg: 'sha256', root } };
  },

  async embed(target: Uint8Array, envelopeBinary: Uint8Array): Promise<Uint8Array> {
    const chunks = parsePngChunks(target);
    const outParts: Uint8Array[] = [PNG_SIG];
    const proofChunk = buildPngChunk(CHMP_TYPE, envelopeBinary);
    let inserted = false;
    for (const c of chunks) {
      if (c.type === 'cHMp') continue;
      if (c.type === 'IEND' && !inserted) {
        outParts.push(proofChunk);
        inserted = true;
      }
      outParts.push(c.raw);
    }
    return concatBytes(...outParts);
  },

  async readEmbedded(source: Uint8Array): Promise<Uint8Array | null> {
    const chunks = parsePngChunks(source);
    const found = chunks.find((c) => c.type === 'cHMp');
    return found ? new Uint8Array(found.data) : null;
  },
};

export { driverWebp } from './webp.ts';
export { extractPsdProcessEvidence } from './psd.ts';
