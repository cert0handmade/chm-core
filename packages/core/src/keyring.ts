import {
  concatBytes,
  signEd25519,
  verifyEd25519,
  zeroize,
} from './crypto.ts';

const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();

const DELEGATE_PREFIX = enc.encode('CHM-DELEGATE-v2\0');
const REVOKE_PREFIX = enc.encode('CHM-REVOKE-v2\0');
const HKDF_INFO_WRAP = enc.encode('CHM-KEYRING-WRAP-v2');

export interface SubkeyDelegation {
  masterPubKey: Uint8Array;
  subPubKey: Uint8Array;
  exp: number;
  deviceLabel: string;
  sig: Uint8Array;
}

export interface SubkeyRevocation {
  masterPubKey: Uint8Array;
  subPubKey: Uint8Array;
  revokedAt: number;
  reason: string;
  sig: Uint8Array;
}

function encodeUint64BE(n: number): Uint8Array {
  const buf = new Uint8Array(8);
  const view = new DataView(buf.buffer);
  view.setUint32(0, Math.floor(n / 0x100000000), false);
  view.setUint32(4, n >>> 0, false);
  return buf;
}

function delegationMessage(subPubKey: Uint8Array, exp: number, deviceLabel: string): Uint8Array {
  return concatBytes(DELEGATE_PREFIX, subPubKey, encodeUint64BE(exp), enc.encode(deviceLabel));
}

function revocationMessage(subPubKey: Uint8Array, revokedAt: number, reason: string): Uint8Array {
  return concatBytes(REVOKE_PREFIX, subPubKey, encodeUint64BE(revokedAt), enc.encode(reason));
}

/** Master Key delegates signing authority to a per-device Subkey */
export async function delegateSubkey(params: {
  masterPrivateKey: CryptoKey;
  masterPubKey: Uint8Array;
  subPubKey: Uint8Array;
  exp: number;
  deviceLabel: string;
}): Promise<SubkeyDelegation> {
  const msg = delegationMessage(params.subPubKey, params.exp, params.deviceLabel);
  const sig = await signEd25519(params.masterPrivateKey, msg);
  return {
    masterPubKey: params.masterPubKey,
    subPubKey: params.subPubKey,
    exp: params.exp,
    deviceLabel: params.deviceLabel,
    sig,
  };
}

export async function verifySubkeyDelegation(
  delegation: SubkeyDelegation,
  nowSec = Math.floor(Date.now() / 1000)
): Promise<boolean> {
  if (nowSec > delegation.exp) return false;
  const msg = delegationMessage(delegation.subPubKey, delegation.exp, delegation.deviceLabel);
  return verifyEd25519(delegation.masterPubKey, msg, delegation.sig);
}

/** Master Key revokes a lost/compromised device Subkey */
export async function createSubkeyRevocation(params: {
  masterPrivateKey: CryptoKey;
  masterPubKey: Uint8Array;
  subPubKey: Uint8Array;
  revokedAt: number;
  reason: string;
}): Promise<SubkeyRevocation> {
  const msg = revocationMessage(params.subPubKey, params.revokedAt, params.reason);
  const sig = await signEd25519(params.masterPrivateKey, msg);
  return {
    masterPubKey: params.masterPubKey,
    subPubKey: params.subPubKey,
    revokedAt: params.revokedAt,
    reason: params.reason,
    sig,
  };
}

export async function verifySubkeyRevocation(revocation: SubkeyRevocation): Promise<boolean> {
  const msg = revocationMessage(revocation.subPubKey, revocation.revokedAt, revocation.reason);
  return verifyEd25519(revocation.masterPubKey, msg, revocation.sig);
}

export interface WrappedSecret {
  salt: Uint8Array;
  iv: Uint8Array;
  ciphertext: Uint8Array;
}

async function deriveAesGcmKey(prfSecret: Uint8Array, salt: Uint8Array): Promise<CryptoKey> {
  const baseKey = await subtle.importKey('raw', new Uint8Array(prfSecret), 'HKDF', false, ['deriveKey']);
  return subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(salt), info: HKDF_INFO_WRAP },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

/**
 * Wrap raw secret bytes (e.g. Master Key seed or Drive appdata payload)
 * using WebAuthn PRF output / passphrase-derived secret via HKDF-SHA256 + AES-256-GCM.
 */
export async function wrapSecretWithPrf(
  secretBytes: Uint8Array,
  prfOutput: Uint8Array
): Promise<WrappedSecret> {
  const salt = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveAesGcmKey(prfOutput, salt);
  const ct = new Uint8Array(
    await subtle.encrypt({ name: 'AES-GCM', iv }, key, new Uint8Array(secretBytes))
  );
  return { salt, iv, ciphertext: ct };
}

export async function unwrapSecretWithPrf(
  wrapped: WrappedSecret,
  prfOutput: Uint8Array
): Promise<Uint8Array> {
  const key = await deriveAesGcmKey(prfOutput, wrapped.salt);
  const plain = new Uint8Array(
    await subtle.decrypt(
      { name: 'AES-GCM', iv: new Uint8Array(wrapped.iv) },
      key,
      new Uint8Array(wrapped.ciphertext)
    )
  );
  return plain;
}

/** Helper to safely use a temporary unwrapped secret and guarantee zeroize on exit */
export async function withUnwrappedSecret<T>(
  wrapped: WrappedSecret,
  prfOutput: Uint8Array,
  fn: (secret: Uint8Array) => Promise<T>
): Promise<T> {
  const secret = await unwrapSecretWithPrf(wrapped, prfOutput);
  try {
    return await fn(secret);
  } finally {
    zeroize(secret);
  }
}
