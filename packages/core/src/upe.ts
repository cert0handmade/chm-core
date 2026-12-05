import { decodeCBOR, encodeCBOR, type CBORValue } from './cbor.ts';
import {
  bytesEqual,
  concatBytes,
  diffMerkleParts,
  signEd25519,
  verifyEd25519,
} from './crypto.ts';
import type {
  CHMUPE,
  Layer1Exact,
  UnsignedCHMUPE,
  VerificationResult,
} from './types.ts';

export const CHM_BINARY_MAGIC = new Uint8Array([0x43, 0x48, 0x4d, 0x02]); // "CHM\x02"
const DOMAIN_PREFIX = new TextEncoder().encode('CHM-UPE-v2\0');

function upePayloadToMap(upe: UnsignedCHMUPE): Map<number, CBORValue> {
  const m = new Map<number, CBORValue>();
  m.set(1, upe.v);
  m.set(2, upe.id);
  m.set(3, upe.iat);
  m.set(4, upe.media);
  m.set(5, upe.fmt);

  const issuerMap = new Map<number, CBORValue>();
  issuerMap.set(1, upe.issuer.masterPubKey);
  if (upe.issuer.subPubKey) issuerMap.set(2, upe.issuer.subPubKey);
  if (upe.issuer.delegationSig) issuerMap.set(3, upe.issuer.delegationSig);
  if (upe.issuer.handle) issuerMap.set(4, upe.issuer.handle);
  m.set(6, issuerMap);

  const l1Map = new Map<number, CBORValue>();
  l1Map.set(1, upe.l1.alg);
  l1Map.set(2, upe.l1.root);
  if (upe.l1.parts && upe.l1.parts.length > 0) {
    l1Map.set(
      3,
      upe.l1.parts.map((p) => {
        const pm = new Map<number, CBORValue>();
        pm.set(1, p.path);
        pm.set(2, p.hash);
        return pm;
      })
    );
  }
  m.set(7, l1Map);

  if (upe.l2) {
    const l2Map = new Map<number, CBORValue>();
    if (upe.l2.pdq) l2Map.set(1, upe.l2.pdq);
    if (upe.l2.wmId) l2Map.set(2, upe.l2.wmId);
    if (upe.l2.geoHash) l2Map.set(3, upe.l2.geoHash);
    if (upe.l2.multiViewPhash) l2Map.set(4, upe.l2.multiViewPhash);
    if (upe.l2.chromaprint) l2Map.set(5, upe.l2.chromaprint);
    m.set(8, l2Map);
  }

  return m;
}

export async function signUPE(
  unsigned: UnsignedCHMUPE,
  signingPrivateKey: CryptoKey
): Promise<CHMUPE> {
  const payloadBytes = encodeCBOR(upePayloadToMap(unsigned));
  const signingInput = concatBytes(DOMAIN_PREFIX, payloadBytes);
  const sig = await signEd25519(signingPrivateKey, signingInput);
  return { ...unsigned, sig };
}

export function encodeUPE(upe: CHMUPE): Uint8Array {
  const map = upePayloadToMap(upe);
  map.set(99, upe.sig);
  return concatBytes(CHM_BINARY_MAGIC, encodeCBOR(map));
}

export function decodeUPE(binary: Uint8Array): CHMUPE {
  if (
    binary.length < 5 ||
    binary[0] !== CHM_BINARY_MAGIC[0] ||
    binary[1] !== CHM_BINARY_MAGIC[1] ||
    binary[2] !== CHM_BINARY_MAGIC[2] ||
    binary[3] !== CHM_BINARY_MAGIC[3]
  ) {
    throw new Error('Invalid CHM-UPE v2 magic header');
  }
  const root = decodeCBOR(binary.subarray(4));
  if (!(root instanceof Map)) throw new Error('CHM-UPE root must be a CBOR map');

  const issuerMap = root.get(6) as Map<number, CBORValue>;
  const l1Map = root.get(7) as Map<number, CBORValue>;
  const rawParts = l1Map.get(3) as Array<Map<number, CBORValue>> | undefined;

  const upe: CHMUPE = {
    v: root.get(1) as 2,
    id: root.get(2) as Uint8Array,
    iat: root.get(3) as number,
    media: root.get(4) as CHMUPE['media'],
    fmt: root.get(5) as string,
    issuer: {
      masterPubKey: issuerMap.get(1) as Uint8Array,
      subPubKey: issuerMap.get(2) as Uint8Array | undefined,
      delegationSig: issuerMap.get(3) as Uint8Array | undefined,
      handle: issuerMap.get(4) as string | undefined,
    },
    l1: {
      alg: l1Map.get(1) as Layer1Exact['alg'],
      root: l1Map.get(2) as Uint8Array,
      parts: rawParts?.map((pm) => ({
        path: pm.get(1) as string,
        hash: pm.get(2) as Uint8Array,
      })),
    },
    sig: root.get(99) as Uint8Array,
  };
  return upe;
}

export async function verifyUPESignature(upe: CHMUPE): Promise<boolean> {
  const { sig, ...unsigned } = upe;
  const payloadBytes = encodeCBOR(upePayloadToMap(unsigned));
  const signingInput = concatBytes(DOMAIN_PREFIX, payloadBytes);
  const verifyKey = upe.issuer.subPubKey ?? upe.issuer.masterPubKey;
  return verifyEd25519(verifyKey, signingInput, sig);
}

/**
 * Trust State Machine evaluator.
 * Honest scope: verifies cryptographic provenance & tamper detection, NOT DRM or AI detection.
 */
export async function evaluateTrustState(params: {
  envelope: CHMUPE | null;
  actualL1: Layer1Exact;
  revokedAt?: number;
  offlineRevocationUnchecked?: boolean;
  l2ResilientMatched?: boolean;
}): Promise<VerificationResult> {
  const offline = params.offlineRevocationUnchecked ?? true;
  if (!params.envelope) {
    return {
      state: 'UNVERIFIED',
      signatureValid: false,
      offlineRevocationUnchecked: offline,
      reason: 'No CHM-UPE proof envelope found. This does not indicate AI generation.',
    };
  }

  const sigValid = await verifyUPESignature(params.envelope);
  if (!sigValid) {
    return {
      state: 'TAMPERED',
      signatureValid: false,
      offlineRevocationUnchecked: offline,
      envelope: params.envelope,
      reason: 'Ed25519 signature verification failed; proof envelope may have been altered.',
    };
  }

  if (params.revokedAt !== undefined && params.envelope.iat >= params.revokedAt) {
    return {
      state: 'REVOKED_KEY',
      signatureValid: true,
      offlineRevocationUnchecked: false,
      envelope: params.envelope,
      reason: 'Signing subkey was revoked prior to or at the proof timestamp.',
    };
  }

  if (bytesEqual(params.envelope.l1.root, params.actualL1.root)) {
    return {
      state: 'EXACT_VERIFIED',
      signatureValid: true,
      offlineRevocationUnchecked: offline,
      envelope: params.envelope,
      reason: 'Layer 1 exact hash/Merkle root matches 100% with valid Ed25519 provenance.',
    };
  }

  if (params.envelope.l1.parts && params.actualL1.parts) {
    const { matchedParts, modifiedParts } = diffMerkleParts(
      params.envelope.l1.parts,
      params.actualL1.parts
    );
    if (matchedParts.length > 0) {
      return {
        state: 'PARTIAL_VERIFIED',
        signatureValid: true,
        offlineRevocationUnchecked: offline,
        matchedParts,
        modifiedParts,
        envelope: params.envelope,
        reason: `Partial Merkle match: ${matchedParts.length} original parts intact, ${modifiedParts.length} modified.`,
      };
    }
  }

  if (params.l2ResilientMatched) {
    return {
      state: 'RESILIENT_MATCH',
      signatureValid: true,
      offlineRevocationUnchecked: offline,
      envelope: params.envelope,
      reason: 'Layer 1 differs (e.g. SNS recompression), but Layer 2 perceptual match succeeded.',
    };
  }

  return {
    state: 'TAMPERED',
    signatureValid: true,
    offlineRevocationUnchecked: offline,
    envelope: params.envelope,
    reason: 'Signature is valid, but content hash does not match the signed Layer 1 root.',
  };
}
