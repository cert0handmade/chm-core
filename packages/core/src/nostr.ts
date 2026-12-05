import { toBase64Url, toHex } from './crypto.ts';
import type { CHMUPE } from './types.ts';
import type { SubkeyDelegation, SubkeyRevocation } from './keyring.ts';

export interface NostrUnsignedEvent {
  kind: number;
  created_at: number;
  tags: string[][];
  content: string;
}

/**
 * Build a Nostr kind:30078 (Parameterized Replaceable) public index event
 * for CHM-UPE metadata & Layer 2 perceptual hashes (zero artwork bytes uploaded).
 */
export function buildNostrProofIndexEvent(upe: CHMUPE): NostrUnsignedEvent {
  const idHex = toHex(upe.id);
  const tags: string[][] = [
    ['d', `chm:proof:${idHex}`],
    ['t', 'chm-upe-v2'],
    ['m', upe.fmt],
    ['l1', toHex(upe.l1.root)],
  ];
  if (upe.l2?.pdq) tags.push(['pdq', toHex(upe.l2.pdq)]);
  if (upe.l2?.wmId) tags.push(['wmid', toHex(upe.l2.wmId)]);
  if (upe.l2?.geoHash) tags.push(['geo', toHex(upe.l2.geoHash)]);

  return {
    kind: 30078,
    created_at: upe.iat,
    tags,
    content: JSON.stringify({
      v: upe.v,
      id: idHex,
      media: upe.media,
      fmt: upe.fmt,
      masterPubKey: toHex(upe.issuer.masterPubKey),
      subPubKey: upe.issuer.subPubKey ? toHex(upe.issuer.subPubKey) : undefined,
    }),
  };
}

/**
 * Build a Nostr kind:10078 (Replaceable) Keyring Hub delegation & revocation list event.
 */
export function buildNostrKeyringListEvent(params: {
  delegations: SubkeyDelegation[];
  revocations: SubkeyRevocation[];
  createdAt?: number;
}): NostrUnsignedEvent {
  const createdAt = params.createdAt ?? Math.floor(Date.now() / 1000);
  const tags: string[][] = [
    ['d', 'chm:keyring:v2'],
    ['t', 'chm-keyring-v2'],
  ];
  for (const r of params.revocations) {
    tags.push(['revoked', toHex(r.subPubKey), String(r.revokedAt)]);
  }
  return {
    kind: 10078,
    created_at: createdAt,
    tags,
    content: JSON.stringify({
      delegations: params.delegations.map((d) => ({
        subPubKey: toHex(d.subPubKey),
        exp: d.exp,
        deviceLabel: d.deviceLabel,
        sig: toBase64Url(d.sig),
      })),
      revocations: params.revocations.map((r) => ({
        subPubKey: toHex(r.subPubKey),
        revokedAt: r.revokedAt,
        reason: r.reason,
        sig: toBase64Url(r.sig),
      })),
    }),
  };
}
