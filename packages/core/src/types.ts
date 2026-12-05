export type MediaKind = '2d' | '3d' | 'audio' | 'video' | 'text';

export interface CHMIssuer {
  /** Master Ed25519 public key (32 bytes) */
  masterPubKey: Uint8Array;
  /** Optional device subkey Ed25519 public key (32 bytes) */
  subPubKey?: Uint8Array;
  /** Master signature delegating subPubKey (64 bytes) */
  delegationSig?: Uint8Array;
  /** Optional creator handle / Nostr npub */
  handle?: string;
}

export interface MerklePart {
  path: string;
  hash: Uint8Array;
}

export interface Layer1Exact {
  alg: 'sha256' | 'merkle-sha256';
  root: Uint8Array;
  parts?: MerklePart[];
}

export interface Layer2Resilient {
  pdq?: Uint8Array;
  wmId?: Uint8Array;
  geoHash?: Uint8Array;
  multiViewPhash?: Uint8Array[];
  chromaprint?: Uint8Array;
  keyframePhash?: Array<{ ptsMs: number; hash: Uint8Array }>;
}

export interface ProcessMetrics2D {
  kind: '2d';
  layerCount: number;
  blendModeDiversity: number;
  hasVectorOrMask: boolean;
  strokeEntropy?: number;
  canvasPx: [number, number];
}

export interface ProcessMetrics3D {
  kind: '3d';
  vertexCount: number;
  quadRatio: number;
  uvUniformity: number;
  boneCount: number;
  blendShapeCount: number;
  materialCount: number;
}

export interface ProcessMetricsAV {
  kind: 'av';
  durationMs: number;
  trackCount: number;
  sampleRate?: number;
  fps?: number;
}

export interface Layer3ProcessEvidence {
  sourceFmt: string;
  sourceHash: Uint8Array;
  metrics: ProcessMetrics2D | ProcessMetrics3D | ProcessMetricsAV;
}

/** CHM-UPE v2 Unified Proof Envelope */
export interface CHMUPE {
  v: 2;
  id: Uint8Array;
  iat: number;
  media: MediaKind;
  fmt: string;
  issuer: CHMIssuer;
  l1: Layer1Exact;
  l2?: Layer2Resilient;
  l3?: Layer3ProcessEvidence;
  sig: Uint8Array;
}

export type UnsignedCHMUPE = Omit<CHMUPE, 'sig'>;

export type TrustState =
  | 'EXACT_VERIFIED'
  | 'PARTIAL_VERIFIED'
  | 'RESILIENT_MATCH'
  | 'REVOKED_KEY'
  | 'TAMPERED'
  | 'UNVERIFIED';

export interface VerificationResult {
  state: TrustState;
  signatureValid: boolean;
  offlineRevocationUnchecked: boolean;
  matchedParts?: string[];
  modifiedParts?: string[];
  envelope?: CHMUPE;
  reason: string;
}

export interface DetectedFormat {
  media: MediaKind;
  fmt: string;
  driverId: 'driver-2d' | 'driver-3d' | 'driver-av' | 'driver-text';
  isWorkSource: boolean;
}

export interface CHMDriver {
  readonly id: DetectedFormat['driverId'];
  readonly supportedFormats: readonly string[];
  canHandle(headerBytes: Uint8Array): boolean;
  extractProofData(
    bytes: Uint8Array,
    options?: { generateL2?: boolean }
  ): Promise<{ l1: Layer1Exact; l2?: Layer2Resilient }>;
  embed?(target: Uint8Array, envelopeBinary: Uint8Array): Promise<Uint8Array>;
  readEmbedded(source: Uint8Array): Promise<Uint8Array | null>;
}
