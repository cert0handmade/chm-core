import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildNostrKeyringListEvent,
  buildNostrProofIndexEvent,
  createSubkeyRevocation,
  decodeUPE,
  delegateSubkey,
  encodeUPE,
  evaluateTrustState,
  generateEd25519KeyPair,
  signUPE,
  verifySubkeyDelegation,
  verifySubkeyRevocation,
  withUnwrappedSecret,
  wrapSecretWithPrf,
} from '../src/index.ts';
import { driverWebp } from '../../driver-2d/src/index.ts';
import { driverObj } from '../../driver-3d/src/index.ts';

function makeMinimalWebp(): Uint8Array {
  // RIFF + size(12) + WEBP + VP8  + size(4) + 4 dummy bytes
  const out = new Uint8Array(24);
  const enc = new TextEncoder();
  out.set(enc.encode('RIFF'), 0);
  new DataView(out.buffer).setUint32(4, 16, true);
  out.set(enc.encode('WEBP'), 8);
  out.set(enc.encode('VP8 '), 12);
  new DataView(out.buffer).setUint32(16, 4, true);
  out.set([0xde, 0xad, 0xbe, 0xef], 20);
  return out;
}

test('Keyring Hub: Master delegates Subkey, revokes Subkey, and wraps Master seed with PRF AES-256-GCM', async () => {
  const master = await generateEd25519KeyPair();
  const sub = await generateEd25519KeyPair();

  const delegation = await delegateSubkey({
    masterPrivateKey: master.privateKey,
    masterPubKey: master.publicKeyRaw,
    subPubKey: sub.publicKeyRaw,
    exp: 1900000000,
    deviceLabel: 'iPad Pro Studio',
  });
  assert.equal(await verifySubkeyDelegation(delegation, 1765000000), true);
  assert.equal(await verifySubkeyDelegation(delegation, 1900000001), false);

  const revocation = await createSubkeyRevocation({
    masterPrivateKey: master.privateKey,
    masterPubKey: master.publicKeyRaw,
    subPubKey: sub.publicKeyRaw,
    revokedAt: 1765000500,
    reason: 'device-lost',
  });
  assert.equal(await verifySubkeyRevocation(revocation), true);

  const keyringEvent = buildNostrKeyringListEvent({
    delegations: [delegation],
    revocations: [revocation],
    createdAt: 1765000501,
  });
  assert.equal(keyringEvent.kind, 10078);
  assert.ok(keyringEvent.tags.some((t) => t[0] === 'revoked'));

  // PRF AES-256-GCM wrap/unwrap + zeroize
  const prfOutput = globalThis.crypto.getRandomValues(new Uint8Array(32));
  const masterSeed = new Uint8Array(32).fill(42);
  const wrapped = await wrapSecretWithPrf(masterSeed, prfOutput);
  let capturedRef: Uint8Array | null = null;
  await withUnwrappedSecret(wrapped, prfOutput, async (plain) => {
    assert.deepEqual(plain, masterSeed);
    capturedRef = plain;
  });
  assert.deepEqual(capturedRef, new Uint8Array(32)); // zeroized on exit
});

test('WebP CHMP RIFF chunk embed & EXACT_VERIFIED + Nostr kind:30078 index', async () => {
  const kp = await generateEd25519KeyPair();
  const webp = makeMinimalWebp();
  const { l1 } = await driverWebp.extractProofData(webp);
  const upe = await signUPE(
    {
      v: 2,
      id: new Uint8Array(16).fill(3),
      iat: 1765000200,
      media: '2d',
      fmt: 'image/webp',
      issuer: { masterPubKey: kp.publicKeyRaw },
      l1,
    },
    kp.privateKey
  );
  const signedWebp = await driverWebp.embed!(webp, encodeUPE(upe));
  const raw = await driverWebp.readEmbedded(signedWebp);
  assert.ok(raw);
  const decoded = decodeUPE(raw);
  const res = await evaluateTrustState({
    envelope: decoded,
    actualL1: (await driverWebp.extractProofData(signedWebp)).l1,
  });
  assert.equal(res.state, 'EXACT_VERIFIED');

  const nostrEvent = buildNostrProofIndexEvent(decoded);
  assert.equal(nostrEvent.kind, 30078);
  assert.ok(nostrEvent.tags.some((t) => t[0] === 'm' && t[1] === 'image/webp'));
});

test('Wavefront OBJ # CHM-PROOF: embed & EXACT_VERIFIED round-trip', async () => {
  const kp = await generateEd25519KeyPair();
  const objBytes = new TextEncoder().encode('o Cube\nv 0 0 0\nv 1 0 0\nv 0 1 0\nf 1 2 3\n');
  const { l1 } = await driverObj.extractProofData(objBytes);
  const upe = await signUPE(
    {
      v: 2,
      id: new Uint8Array(16).fill(5),
      iat: 1765000300,
      media: '3d',
      fmt: 'model/obj',
      issuer: { masterPubKey: kp.publicKeyRaw },
      l1,
    },
    kp.privateKey
  );
  const signedObj = await driverObj.embed!(objBytes, encodeUPE(upe));
  const raw = await driverObj.readEmbedded(signedObj);
  assert.ok(raw);
  const res = await evaluateTrustState({
    envelope: decodeUPE(raw),
    actualL1: (await driverObj.extractProofData(signedObj)).l1,
  });
  assert.equal(res.state, 'EXACT_VERIFIED');
});
