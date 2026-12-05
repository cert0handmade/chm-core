import { concatBytes, sha256, type CHMDriver, type Layer1Exact } from '../../core/src/index.ts';

const RIFF_MAGIC = [0x52, 0x49, 0x46, 0x46]; // "RIFF"
const WEBP_MAGIC = [0x57, 0x45, 0x42, 0x50]; // "WEBP"
const CHMP_FOURCC = new Uint8Array([0x43, 0x48, 0x4d, 0x50]); // "CHMP"

interface RiffChunk {
  fourcc: string;
  data: Uint8Array;
  raw: Uint8Array;
}

function isWebp(bytes: Uint8Array): boolean {
  if (bytes.length < 12) return false;
  for (let i = 0; i < 4; i++) {
    if (bytes[i] !== RIFF_MAGIC[i] || bytes[8 + i] !== WEBP_MAGIC[i]) return false;
  }
  return true;
}

function parseWebpChunks(bytes: Uint8Array): RiffChunk[] {
  if (!isWebp(bytes)) throw new Error('Invalid WebP header');
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const chunks: RiffChunk[] = [];
  let offset = 12;
  while (offset + 8 <= bytes.length) {
    const fourcc = String.fromCharCode(
      bytes[offset]!,
      bytes[offset + 1]!,
      bytes[offset + 2]!,
      bytes[offset + 3]!
    );
    const size = view.getUint32(offset + 4, true);
    const paddedSize = size + (size & 1);
    const end = offset + 8 + paddedSize;
    if (offset + 8 + size > bytes.length) throw new Error('Invalid WebP: truncated chunk');
    chunks.push({
      fourcc,
      data: bytes.subarray(offset + 8, offset + 8 + size),
      raw: bytes.subarray(offset, Math.min(end, bytes.length)),
    });
    offset = end;
  }
  return chunks;
}

function buildWebp(chunks: Uint8Array[]): Uint8Array {
  let bodyLen = 4; // "WEBP"
  for (const c of chunks) bodyLen += c.length;
  const header = new Uint8Array(12);
  header.set(RIFF_MAGIC, 0);
  new DataView(header.buffer).setUint32(4, bodyLen, true);
  header.set(WEBP_MAGIC, 8);
  return concatBytes(header, ...chunks);
}

function buildRiffChunk(fourcc: Uint8Array, data: Uint8Array): Uint8Array {
  const pad = data.length & 1;
  const out = new Uint8Array(8 + data.length + pad);
  out.set(fourcc, 0);
  new DataView(out.buffer).setUint32(4, data.length, true);
  out.set(data, 8);
  return out;
}

export const driverWebp: CHMDriver = {
  id: 'driver-2d',
  supportedFormats: ['image/webp'],

  canHandle(headerBytes: Uint8Array): boolean {
    return isWebp(headerBytes);
  },

  async extractProofData(bytes: Uint8Array): Promise<{ l1: Layer1Exact }> {
    const chunks = parseWebpChunks(bytes);
    const canonical = chunks.filter((c) => c.fourcc !== 'CHMP').map((c) => c.raw);
    const root = await sha256(buildWebp(canonical));
    return { l1: { alg: 'sha256', root } };
  },

  async embed(target: Uint8Array, envelopeBinary: Uint8Array): Promise<Uint8Array> {
    const chunks = parseWebpChunks(target)
      .filter((c) => c.fourcc !== 'CHMP')
      .map((c) => c.raw);
    chunks.push(buildRiffChunk(CHMP_FOURCC, envelopeBinary));
    return buildWebp(chunks);
  },

  async readEmbedded(source: Uint8Array): Promise<Uint8Array | null> {
    const found = parseWebpChunks(source).find((c) => c.fourcc === 'CHMP');
    return found ? new Uint8Array(found.data) : null;
  },
};
