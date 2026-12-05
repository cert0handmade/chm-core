import type { MerklePart } from './types.ts';

const subtle = globalThis.crypto.subtle;

export function zeroize(buf: Uint8Array): void {
  buf.fill(0);
}

export function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const a of arrays) total += a.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function toBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]!);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromBase64Url(str: string): Uint8Array {
  const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

export async function sha256(data: Uint8Array): Promise<Uint8Array> {
  const copy = new Uint8Array(data);
  const digest = await subtle.digest('SHA-256', copy);
  return new Uint8Array(digest);
}

export interface Ed25519KeyPair {
  publicKey: CryptoKey;
  privateKey: CryptoKey;
  publicKeyRaw: Uint8Array;
}

export async function generateEd25519KeyPair(): Promise<Ed25519KeyPair> {
  const kp = (await subtle.generateKey('Ed25519', true, ['sign', 'verify'])) as CryptoKeyPair;
  const raw = new Uint8Array(await subtle.exportKey('raw', kp.publicKey));
  return { publicKey: kp.publicKey, privateKey: kp.privateKey, publicKeyRaw: raw };
}

export async function importEd25519PublicKey(raw: Uint8Array): Promise<CryptoKey> {
  return subtle.importKey('raw', new Uint8Array(raw), 'Ed25519', true, ['verify']);
}

export async function signEd25519(privateKey: CryptoKey, message: Uint8Array): Promise<Uint8Array> {
  const sig = await subtle.sign('Ed25519', privateKey, new Uint8Array(message));
  return new Uint8Array(sig);
}

export async function verifyEd25519(
  publicKeyRaw: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array
): Promise<boolean> {
  try {
    const key = await importEd25519PublicKey(publicKeyRaw);
    return await subtle.verify('Ed25519', key, new Uint8Array(signature), new Uint8Array(message));
  } catch {
    return false;
  }
}

/**
 * Compute deterministic Merkle root over sorted part paths.
 * Leaf = SHA-256(0x00 || UTF8(path) || 0x00 || part.hash)
 * Node = SHA-256(0x01 || left || right)
 */
export async function computeMerkleRoot(parts: MerklePart[]): Promise<Uint8Array> {
  if (parts.length === 0) {
    return sha256(new Uint8Array(0));
  }
  const encoder = new TextEncoder();
  const sorted = [...parts].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  let level: Uint8Array[] = await Promise.all(
    sorted.map((p) =>
      sha256(concatBytes(new Uint8Array([0x00]), encoder.encode(p.path), new Uint8Array([0x00]), p.hash))
    )
  );

  while (level.length > 1) {
    const next: Uint8Array[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i]!;
      const right = level[i + 1] ?? left;
      next.push(await sha256(concatBytes(new Uint8Array([0x01]), left, right)));
    }
    level = next;
  }
  return level[0]!;
}

export function diffMerkleParts(
  expected: MerklePart[],
  actual: MerklePart[]
): { matchedParts: string[]; modifiedParts: string[] } {
  const actualMap = new Map(actual.map((p) => [p.path, p.hash]));
  const matchedParts: string[] = [];
  const modifiedParts: string[] = [];
  for (const exp of expected) {
    const act = actualMap.get(exp.path);
    if (act && bytesEqual(exp.hash, act)) {
      matchedParts.push(exp.path);
    } else {
      modifiedParts.push(exp.path);
    }
  }
  return { matchedParts, modifiedParts };
}
