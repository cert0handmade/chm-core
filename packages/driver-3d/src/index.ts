import {
  computeMerkleRoot,
  fromBase64Url,
  sha256,
  toBase64Url,
  type CHMDriver,
  type Layer1Exact,
  type MerklePart,
} from '../../core/src/index.ts';

const GLB_MAGIC = 0x46546c67; // "glTF" little-endian
const CHUNK_JSON = 0x4e4f534a; // "JSON"
const CHUNK_BIN = 0x004e4942; // "BIN\0"
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8');

interface ParsedGlb {
  version: number;
  json: Record<string, unknown>;
  binChunk: Uint8Array | null;
}

function parseGlb(bytes: Uint8Array): ParsedGlb {
  if (bytes.length < 20) throw new Error('Invalid GLB: too short');
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (view.getUint32(0, true) !== GLB_MAGIC) throw new Error('Invalid GLB magic');
  const version = view.getUint32(4, true);

  let offset = 12;
  let json: Record<string, unknown> | null = null;
  let binChunk: Uint8Array | null = null;

  while (offset + 8 <= bytes.length) {
    const chunkLen = view.getUint32(offset, true);
    const chunkType = view.getUint32(offset + 4, true);
    const data = bytes.subarray(offset + 8, offset + 8 + chunkLen);
    if (chunkType === CHUNK_JSON) {
      json = JSON.parse(textDecoder.decode(data)) as Record<string, unknown>;
    } else if (chunkType === CHUNK_BIN) {
      binChunk = data;
    }
    offset += 8 + chunkLen;
  }
  if (!json) throw new Error('Invalid GLB: missing JSON chunk');
  return { version, json, binChunk };
}

function pad4(bytes: Uint8Array, padByte: number): Uint8Array {
  const rem = bytes.length % 4;
  if (rem === 0) return bytes;
  const padded = new Uint8Array(bytes.length + (4 - rem));
  padded.set(bytes);
  padded.fill(padByte, bytes.length);
  return padded;
}

function buildGlb(version: number, json: Record<string, unknown>, binChunk: Uint8Array | null): Uint8Array {
  const jsonBytes = pad4(textEncoder.encode(JSON.stringify(json)), 0x20);
  const binBytes = binChunk ? pad4(binChunk, 0x00) : null;
  const totalLen = 12 + 8 + jsonBytes.length + (binBytes ? 8 + binBytes.length : 0);

  const out = new Uint8Array(totalLen);
  const view = new DataView(out.buffer);
  view.setUint32(0, GLB_MAGIC, true);
  view.setUint32(4, version, true);
  view.setUint32(8, totalLen, true);

  let offset = 12;
  view.setUint32(offset, jsonBytes.length, true);
  view.setUint32(offset + 4, CHUNK_JSON, true);
  out.set(jsonBytes, offset + 8);
  offset += 8 + jsonBytes.length;

  if (binBytes) {
    view.setUint32(offset, binBytes.length, true);
    view.setUint32(offset + 4, CHUNK_BIN, true);
    out.set(binBytes, offset + 8);
  }
  return out;
}

/**
 * GLB / glTF 2.0 / VRM driver:
 * - Embeds CHM-UPE into root `extras.chm_proof` (NEVER touches extensionsRequired/extensionsUsed)
 * - Builds per-part Merkle Tree over meshes, materials, nodes, and BIN payload for partial avatar provenance
 */
export const driver3d: CHMDriver = {
  id: 'driver-3d',
  supportedFormats: ['model/gltf-binary'],

  canHandle(headerBytes: Uint8Array): boolean {
    if (headerBytes.length < 4) return false;
    const view = new DataView(headerBytes.buffer, headerBytes.byteOffset, 4);
    return view.getUint32(0, true) === GLB_MAGIC;
  },

  async extractProofData(bytes: Uint8Array): Promise<{ l1: Layer1Exact }> {
    const { json, binChunk } = parseGlb(bytes);
    const parts: MerklePart[] = [];

    const meshes = Array.isArray(json.meshes) ? json.meshes : [];
    for (let i = 0; i < meshes.length; i++) {
      const mesh = meshes[i] as Record<string, unknown>;
      const name = typeof mesh.name === 'string' && mesh.name ? mesh.name : `mesh_${i}`;
      parts.push({
        path: `mesh/${name}`,
        hash: await sha256(textEncoder.encode(JSON.stringify(mesh))),
      });
    }

    const materials = Array.isArray(json.materials) ? json.materials : [];
    for (let i = 0; i < materials.length; i++) {
      const mat = materials[i] as Record<string, unknown>;
      const name = typeof mat.name === 'string' && mat.name ? mat.name : `material_${i}`;
      parts.push({
        path: `material/${name}`,
        hash: await sha256(textEncoder.encode(JSON.stringify(mat))),
      });
    }

    const nodes = Array.isArray(json.nodes) ? json.nodes : [];
    for (let i = 0; i < nodes.length; i++) {
      const node = nodes[i] as Record<string, unknown>;
      const name = typeof node.name === 'string' && node.name ? node.name : `node_${i}`;
      parts.push({
        path: `node/${name}`,
        hash: await sha256(textEncoder.encode(JSON.stringify(node))),
      });
    }

    if (binChunk) {
      parts.push({
        path: 'bin/buffer0',
        hash: await sha256(binChunk),
      });
    }

    const root = await computeMerkleRoot(parts);
    return { l1: { alg: 'merkle-sha256', root, parts } };
  },

  async embed(target: Uint8Array, envelopeBinary: Uint8Array): Promise<Uint8Array> {
    const { version, json, binChunk } = parseGlb(target);
    const nextJson: Record<string, unknown> = { ...json };
    const existingExtras =
      typeof nextJson.extras === 'object' && nextJson.extras !== null
        ? (nextJson.extras as Record<string, unknown>)
        : {};
    // Strictly use extras.chm_proof — NEVER add to extensionsRequired or extensionsUsed
    nextJson.extras = {
      ...existingExtras,
      chm_proof: toBase64Url(envelopeBinary),
    };
    return buildGlb(version, nextJson, binChunk);
  },

  async readEmbedded(source: Uint8Array): Promise<Uint8Array | null> {
    const { json } = parseGlb(source);
    const extras = json.extras as Record<string, unknown> | undefined;
    if (!extras || typeof extras.chm_proof !== 'string') return null;
    return fromBase64Url(extras.chm_proof);
  },
};

export { driverObj } from './obj.ts';
export { extractBlendProcessEvidence } from './blend.ts';
